use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use oxrdf::{BlankNodeRef, NamedOrBlankNodeRef, TermRef, Triple, TripleRef};
use oxttl::{NTriplesParser, TurtleParser};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    Failure, Operation,
    authority::{APPEND, READ, WRITE},
    forest::{not_found, tree},
};

use super::{Counts, Import, Outcome, conflict, decide};

pub(super) const EXTERNAL_REFERENCE_VOCAB: &str = "urn:tixology:external-reference:";

const MAX_TRIPLES: usize = 2_048;
pub(super) const MAX_GRAPH_BYTES: usize = 256 * 1024;
pub(super) const MAX_BLANK_NODES: usize = 256;
pub(super) const MAX_LOCAL_REFERENCES: usize = 256;
pub(super) const MAX_ISOMORPHISM_STEPS: usize = 65_536;

#[derive(Deserialize)]
pub(super) struct StoredGraph {
    pub(super) document: String,
    updated_at: Option<i64>,
    pub(super) version: i64,
    assertion_index: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RdfEdit {
    pub(crate) destination: String,
    pub(crate) source: String,
    pub(crate) expected_version: i64,
    pub(crate) content: String,
}

pub(crate) struct PreparedRdf {
    pub(crate) before: String,
    pub(crate) review_paths: BTreeSet<String>,
    pub(crate) read_paths: BTreeSet<String>,
    canonical: String,
}

impl Operation<'_> {
    pub(crate) fn rdf_version(&self, edit: &RdfEdit) -> Result<i64, Failure> {
        self.import_version(&edit.destination, &edit.source)
    }

    fn local_source(&self, destination: &str, source: &str) -> Result<bool, Failure> {
        Ok(!self
            .query(
                "SELECT 1 AS present FROM rdf_local_sources WHERE destination=?1 AND source=?2",
                &[json!(destination), json!(source)],
            )?
            .is_empty())
    }

    pub(crate) fn require_unowned(&self, destination: &str, source: &str) -> Result<(), Failure> {
        if self.local_source(destination, source)? {
            return Err(conflict(source, "local source requires ontology_patch"));
        }
        Ok(())
    }

    pub(crate) fn patch_content(
        &self,
        edit: &RdfEdit,
        add: &str,
        retract: &str,
    ) -> Result<String, Failure> {
        if edit.expected_version != 0 && !self.local_source(&edit.destination, &edit.source)? {
            return Err(conflict(&edit.source, "source is not local"));
        }
        let add = parse_graph(add)?;
        let retract = parse_graph(retract)?;
        if add.is_empty() && retract.is_empty()
            || !add.is_disjoint(&retract)
            || add
                .iter()
                .chain(&retract)
                .any(|t| blank_nodes(t.as_ref()).next().is_some())
        {
            return Err(Failure::bad_request(
                "patch requires disjoint nonempty changes without blank nodes",
            ));
        }
        let mut graph = HashSet::new();
        if let Some(head) = self.load_import_graph(&edit.destination, &edit.source)? {
            if self.visible_rdf_snapshot(&head.document)? != head.document {
                return Err(not_found());
            }
            graph = read_graph(&head.document)?;
        }
        if !retract.is_subset(&graph) || !add.is_disjoint(&graph) {
            return Err(conflict(
                &edit.source,
                "missing retraction or existing addition",
            ));
        }
        graph.retain(|t| !retract.contains(t));
        graph.extend(add);
        Ok(serialize(graph.iter()))
    }

    pub(crate) fn prepare_rdf_edit(&self, edit: &RdfEdit) -> Result<PreparedRdf, Failure> {
        let incoming = parse_graph(&edit.content)?;
        for triple in &incoming {
            check_external_reference_owner(triple.as_ref())?;
        }
        let stored = self.load_import_graph(&edit.destination, &edit.source)?;
        let before = stored.map_or_else(String::new, |graph| graph.document);
        let current = read_graph(&before)?;
        let mut terms = HashMap::new();
        let mut review_paths = BTreeSet::from([edit.destination.clone()]);
        let mut read_paths = BTreeSet::new();
        for triple in incoming.iter().chain(&current) {
            for (iri, subject) in iris(triple.as_ref()) {
                if let Some(path) = self.rdf_reference(iri, &mut terms)? {
                    if subject {
                        if !path.starts_with(&edit.destination) {
                            return Err(Failure::forbidden());
                        }
                        review_paths.insert(path.to_owned());
                    } else {
                        read_paths.insert(path.to_owned());
                    }
                }
            }
        }
        Ok(PreparedRdf {
            before,
            review_paths,
            read_paths,
            canonical: serialize(incoming.iter()),
        })
    }

    pub(crate) fn apply_rdf_edit(
        &self,
        edit: &RdfEdit,
        prepared: PreparedRdf,
    ) -> Result<Value, Failure> {
        self.prune_rdf_head_history()?;
        let version = edit
            .expected_version
            .checked_add(1)
            .ok_or_else(Failure::internal)?;
        self.supersede_rdf_publication(&edit.destination, &edit.source)?;
        self.query(
            "INSERT INTO import_graphs (destination, source, document, updated_at, version, staged)
             VALUES (?1, ?2, ?3, ?4, ?5, 0)
             ON CONFLICT (destination, source) DO UPDATE SET
                 document = excluded.document, updated_at = excluded.updated_at,
                 version = excluded.version, staged = excluded.staged",
            &[
                json!(edit.destination),
                json!(edit.source),
                json!(prepared.canonical),
                json!(self.now_micros),
                json!(version),
            ],
        )?;
        self.record_inline_checksum(&edit.destination, &edit.source, &prepared.canonical)?;
        self.sweep_rdf_index()?;
        self.advance_rdf_backfill()?;
        Ok(json!({"destination":edit.destination,"source":edit.source,"version":version}))
    }

    pub(super) fn import_rdf(&self, input: Import) -> Result<Value, Failure> {
        let incoming = parse_graph(&input.content)?;
        let result = self.apply_import_graph(input, &incoming, false, None)?;
        self.sweep_rdf_index()?;
        self.advance_rdf_backfill()?;
        Ok(result)
    }

    pub(super) fn apply_import_graph(
        &self,
        input: Import,
        incoming: &HashSet<Triple>,
        staged: bool,
        candidate_index: Option<&str>,
    ) -> Result<Value, Failure> {
        for triple in incoming {
            check_external_reference_owner(triple.as_ref())?;
        }
        self.check_graph_terms(incoming, &input.destination)?;
        let stored = self.load_import_graph(&input.destination, &input.source)?;
        let same = if let Some(stored) = &stored {
            let current = read_graph(&stored.document)?;
            // The old assertions may be retracted, so reauthorize their subjects
            // and references before comparing records or applying a policy.
            self.check_graph_terms(&current, &input.destination)?;
            match (candidate_index, stored.assertion_index.as_deref()) {
                (Some(candidate), Some(active)) => {
                    self.indexed_named_assertions_equal(candidate, active)?
                        && equivalent_blank_components(incoming, &current, MAX_ISOMORPHISM_STEPS)?
                }
                _ => equivalent(incoming, &current)?,
            }
        } else {
            false
        };
        self.apply_validated_rdf(
            input,
            same,
            stored.map(|stored| stored.updated_at),
            if staged {
                None
            } else {
                Some(serialize(incoming.iter()))
            },
            None,
        )
    }

    pub(super) fn apply_validated_rdf(
        &self,
        input: Import,
        same: bool,
        stored: Option<Option<i64>>,
        document: Option<String>,
        checked: Option<super::stage::CheckedPublication>,
    ) -> Result<Value, Failure> {
        self.require_unowned(&input.destination, &input.source)?;
        if stored.is_some() && !same && tree(&input.destination) == "history" {
            return Err(conflict(&input.source, "history graphs are immutable"));
        }
        let outcome = decide(
            input.policy,
            same,
            stored.is_some(),
            input.updated_at,
            stored.flatten(),
        )
        .map_err(|reason| conflict(&input.source, reason))?;
        let mut counts = Counts::default();
        counts.add(outcome);
        let mut response = counts.response();
        if outcome != Outcome::Skipped {
            if checked.is_none()
                && let Some(warnings) = self.check_rdf_write(
                    &input.destination,
                    document.as_ref().map(|_| input.content.as_str()),
                    true,
                )?
            {
                response["warnings"] = warnings;
            }
            self.prune_rdf_head_history()?;
            self.supersede_rdf_publication(&input.destination, &input.source)?;
            let first_version = if outcome == Outcome::Created {
                self.import_version(&input.destination, &input.source)?
                    .checked_add(1)
                    .ok_or_else(Failure::internal)?
            } else {
                1
            };
            self.query(
                "INSERT INTO import_graphs (destination, source, document, updated_at, staged, version)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT (destination, source) DO UPDATE SET
                     document = excluded.document, updated_at = excluded.updated_at,
                     version = import_graphs.version + 1,
                     staged = excluded.staged",
                &[
                    json!(input.destination),
                    json!(input.source),
                    json!(document.as_deref().unwrap_or_default()),
                    json!(input.updated_at),
                    json!(u8::from(document.is_none())),
                    json!(first_version),
                ],
            )?;
            if let Some(document) = document {
                self.record_inline_checksum(&input.destination, &input.source, &document)?;
                self.capture_rdf_mirror_revision(&input.destination, &input.source)?;
            }
        }
        Ok(response)
    }

    pub(crate) fn export_rdf(&self, destination: &str, source: &str) -> Result<Value, Failure> {
        let stored = self
            .load_import_graph(destination, source)?
            .ok_or_else(|| Failure::new(404, "graph not found"))?;
        Ok(
            json!({"turtle": self.visible_rdf_snapshot(&stored.document)?, "version": stored.version}),
        )
    }

    pub(crate) fn visible_rdf_part(&self, document: &str) -> Result<String, Failure> {
        let mut terms = HashMap::new();
        let mut visible = String::new();
        let parsed = document
            .split_inclusive('\n')
            .map(|line| {
                NTriplesParser::new()
                    .for_slice(line.as_bytes())
                    .next()
                    .ok_or_else(Failure::internal)?
                    .map(|triple| (line, triple))
                    .map_err(|_| Failure::internal())
            })
            .collect::<Result<Vec<_>, _>>()?;
        for (line, triple) in &parsed {
            let mut allowed = true;
            for (iri, _) in iris(triple.as_ref()) {
                match self.rdf_reference(iri, &mut terms) {
                    Ok(_) => {}
                    Err(error) if error.status == 404 => allowed = false,
                    Err(error) => return Err(error),
                }
            }
            if allowed {
                visible.push_str(line);
            }
        }
        Ok(visible)
    }

    pub(crate) fn visible_rdf_snapshot(&self, document: &str) -> Result<String, Failure> {
        self.visible_rdf_snapshot_with_scope(document, None)
    }

    pub(crate) fn visible_rdf_snapshot_with_scope(
        &self,
        document: &str,
        pinned_branches: Option<&[String]>,
    ) -> Result<String, Failure> {
        let graph = read_graph(document)?;
        let mut visible = Vec::new();
        let mut terms = HashMap::new();
        for triple in &graph {
            let mut allowed = true;
            for (iri, _) in iris(triple.as_ref()) {
                match self.rdf_reference(iri, &mut terms) {
                    Ok(Some(path))
                        if pinned_branches.is_some_and(|branches| {
                            !branches.iter().any(|branch| path.starts_with(branch))
                        }) =>
                    {
                        allowed = false
                    }
                    Ok(_) => {}
                    Err(error) if error.status == 404 => allowed = false,
                    Err(error) => return Err(error),
                }
            }
            if allowed {
                visible.push(triple);
            }
        }
        Ok(serialize(visible))
    }

    pub(crate) fn rdf_spec_links(&self, turtle: &str) -> Result<Vec<(String, String)>, Failure> {
        let prefix = format!("urn:tixology:node:{}:", self.project);
        Ok(read_graph(turtle)?
            .into_iter()
            .filter_map(|triple| {
                if triple.predicate.as_str() != "urn:tixology:relation:references" {
                    return None;
                }
                match (triple.subject.as_ref(), triple.object.as_ref()) {
                    (NamedOrBlankNodeRef::NamedNode(subject), TermRef::NamedNode(object)) => {
                        Some((
                            subject.as_str().strip_prefix(&prefix)?.to_owned(),
                            object.as_str().strip_prefix(&prefix)?.to_owned(),
                        ))
                    }
                    _ => None,
                }
            })
            .collect())
    }

    pub(super) fn supersede_rdf_publication(
        &self,
        destination: &str,
        source: &str,
    ) -> Result<(), Failure> {
        self.query(
            "UPDATE rdf_publications SET superseded_at=?3
             WHERE destination=?1 AND source=?2 AND version=(
                 SELECT version FROM import_graphs WHERE destination=?1 AND source=?2 AND staged=1
             )",
            &[json!(destination), json!(source), json!(self.req.now)],
        )?;
        Ok(())
    }

    pub(super) fn load_import_graph(
        &self,
        destination: &str,
        source: &str,
    ) -> Result<Option<StoredGraph>, Failure> {
        let Some(row) = self
            .query(
                "SELECT head.document,head.updated_at,head.version,head.staged,
                    revision.id AS assertion_index
             FROM import_graphs head LEFT JOIN rdf_index_revisions revision
             ON revision.destination=head.destination AND revision.source=head.source
                 AND revision.version=head.version AND revision.ready=1
             WHERE head.destination=?1 AND head.source=?2",
                &[json!(destination), json!(source)],
            )?
            .pop()
        else {
            return Ok(None);
        };
        let staged = row["staged"] == 1;
        let mut stored: StoredGraph =
            serde_json::from_value(row).map_err(|_| Failure::internal())?;
        if staged {
            stored.document = self.load_rdf_publication(destination, source, stored.version)?;
        }
        if !staged
            && let Some(document) = self.indexed_inline_rdf(destination, source, stored.version)?
        {
            stored.document = document;
        }
        Ok(Some(stored))
    }

    pub(super) fn load_rdf_publication(
        &self,
        destination: &str,
        source: &str,
        version: i64,
    ) -> Result<String, Failure> {
        let mut document = String::new();
        let rows = self.query(
                "SELECT publication.parts, coalesce(content.turtle,legacy.turtle,prepared.turtle) AS turtle
                 FROM rdf_publications publication
                 LEFT JOIN rdf_index_revisions revision ON revision.destination=publication.destination
                     AND revision.source=publication.source AND revision.version=publication.version AND revision.transport_ready=1
                 LEFT JOIN rdf_index_parts part ON part.revision=revision.id
                 LEFT JOIN rdf_part_content content ON content.digest=part.digest
                 LEFT JOIN rdf_publication_parts legacy ON legacy.destination=publication.destination
                     AND legacy.source=publication.source AND legacy.version=publication.version
                     AND revision.id IS NULL
                 LEFT JOIN rdf_transfer_payload_parts prepared ON prepared.stage_id=publication.payload_stage
                     AND revision.id IS NULL
                 WHERE publication.destination=?1 AND publication.source=?2 AND publication.version=?3
                 ORDER BY coalesce(part.part,legacy.part,prepared.part)",
                &[json!(destination), json!(source), json!(version)],
            )?;
        let count = rows
            .first()
            .and_then(|row| row["parts"].as_u64())
            .ok_or_else(Failure::internal)? as usize;
        if count > 0 && rows.len() != count {
            return Err(Failure::internal());
        }
        for part in rows.into_iter().take(count) {
            document.push_str(part["turtle"].as_str().ok_or_else(Failure::internal)?);
        }
        Ok(document)
    }

    fn indexed_inline_rdf(
        &self,
        destination: &str,
        source: &str,
        version: i64,
    ) -> Result<Option<String>, Failure> {
        let rows = self.query(
            "SELECT revision.parts, content.turtle FROM rdf_index_revisions revision
             LEFT JOIN rdf_index_parts part ON part.revision=revision.id
             LEFT JOIN rdf_part_content content ON content.digest=part.digest
             WHERE revision.destination=?1 AND revision.source=?2 AND revision.version=?3
                 AND revision.ready=1 ORDER BY part.part",
            &[json!(destination), json!(source), json!(version)],
        )?;
        let Some(count) = rows.first().and_then(|row| row["parts"].as_u64()) else {
            return Ok(None);
        };
        if count == 0 {
            return Ok(Some(String::new()));
        }
        if rows.len() != count as usize {
            return Ok(None);
        }
        let mut document = String::new();
        for row in rows {
            let Some(part) = row["turtle"].as_str() else {
                return Ok(None);
            };
            document.push_str(part);
        }
        Ok(Some(document))
    }

    pub(super) fn check_graph_terms(
        &self,
        graph: &HashSet<Triple>,
        destination: &str,
    ) -> Result<(), Failure> {
        let mut terms = HashMap::new();
        let mut subjects = HashSet::new();
        for triple in graph {
            for (iri, subject) in iris(triple.as_ref()) {
                if let Some(path) = self.rdf_reference(iri, &mut terms)?
                    && subject
                {
                    subjects.insert(path.to_owned());
                }
            }
        }
        for path in subjects {
            let tree = tree(&path);
            let action = if tree == "history" { APPEND } else { WRITE };
            if !path.starts_with(destination) || !self.permitted(tree, &path, action)? {
                return Err(Failure::forbidden());
            }
        }
        Ok(())
    }

    fn rdf_reference<'a, 'b>(
        &self,
        iri: &'a str,
        terms: &'b mut HashMap<&'a str, Option<String>>,
    ) -> Result<Option<&'b str>, Failure> {
        let Some(key) = iri.strip_prefix("urn:tixology:node:") else {
            return Ok(None);
        };
        let (project, id) = key
            .split_once(':')
            .ok_or_else(|| Failure::bad_request("invalid local node IRI"))?;
        if project != self.project {
            return Err(Failure::bad_request("foreign project node IRI"));
        }
        crate::validate_id(id)?;
        if !terms.contains_key(id) {
            if terms.len() == MAX_LOCAL_REFERENCES {
                return Err(rdf_limit());
            }
            let path = match self.load_node(id) {
                Ok(node) if self.permitted(tree(&node.path), &node.path, READ)? => Some(node.path),
                Ok(_) => None,
                Err(error) if error.status == 404 => None,
                Err(error) => return Err(error),
            };
            terms.insert(id, path);
        }
        terms[id].as_deref().map(Some).ok_or_else(not_found)
    }
}

pub(super) fn check_external_reference_owner(triple: TripleRef<'_>) -> Result<(), Failure> {
    if iris(triple).any(|(iri, _)| iri.starts_with("urn:tixology:artifact:")) {
        return Err(Failure::bad_request(
            "attach catalog artifacts through the artifact links API",
        ));
    }
    if triple
        .predicate
        .as_str()
        .starts_with(EXTERNAL_REFERENCE_VOCAB)
        && let NamedOrBlankNodeRef::NamedNode(subject) = triple.subject
        && (subject.as_str().starts_with("urn:tixology:node:")
            || subject.as_str().starts_with("urn:tixology:project:"))
    {
        return Err(Failure::forbidden());
    }
    Ok(())
}

pub(super) fn iris(triple: TripleRef<'_>) -> impl Iterator<Item = (&str, bool)> {
    let subject = match triple.subject {
        NamedOrBlankNodeRef::NamedNode(iri) => Some((iri.as_str(), true)),
        NamedOrBlankNodeRef::BlankNode(_) => None,
    };
    let object = match triple.object {
        TermRef::NamedNode(iri) => Some(iri.as_str()),
        TermRef::Literal(literal) => Some(literal.datatype().as_str()),
        TermRef::BlankNode(_) => None,
    };
    [
        subject,
        Some((triple.predicate.as_str(), false)),
        object.map(|iri| (iri, false)),
    ]
    .into_iter()
    .flatten()
}

pub(super) fn rdf_limit() -> Failure {
    Failure::new(413, "RDF graph exceeds processing limits")
}

pub(super) fn parse_graph(content: &str) -> Result<HashSet<Triple>, Failure> {
    parse_with(content, |t| t)
}

// Turtle can generate fresh blank identifiers on every parse. Assign local
// names in encounter order before the set loses that order.
pub(super) fn candidate_graph(content: &str) -> Result<HashSet<Triple>, Failure> {
    let mut names = HashMap::new();
    parse_with(content, |triple| {
        for node in blank_nodes(triple.as_ref()) {
            let index = names.len();
            names
                .entry(node.into_owned())
                .or_insert_with(|| oxrdf::BlankNode::new_unchecked(format!("b{index}")));
        }
        relabel(triple.as_ref(), |node| {
            names.get(&node.into_owned()).map(|n| n.as_ref())
        })
        .expect("each blank node has a local name")
        .into_owned()
    })
}

fn parse_with(
    content: &str,
    mut normalize: impl FnMut(Triple) -> Triple,
) -> Result<HashSet<Triple>, Failure> {
    let mut graph = HashSet::new();
    let mut blank = HashSet::new();
    let mut bytes = 0;
    for (count, triple) in TurtleParser::new()
        .for_slice(content.as_bytes())
        .enumerate()
    {
        if count == MAX_TRIPLES {
            return Err(rdf_limit());
        }
        let triple = triple.map_err(|_| Failure::bad_request("invalid Turtle graph"))?;
        bytes += triple.to_string().len() + 3;
        blank.extend(blank_nodes(triple.as_ref()).map(|node| node.as_str().to_owned()));
        if bytes > MAX_GRAPH_BYTES || blank.len() > MAX_BLANK_NODES {
            return Err(rdf_limit());
        }
        graph.insert(normalize(triple));
    }
    Ok(graph)
}

pub(super) fn read_graph(document: &str) -> Result<HashSet<Triple>, Failure> {
    NTriplesParser::new()
        .for_slice(document.as_bytes())
        .collect::<Result<_, _>>()
        .map_err(|_| Failure::internal())
}

fn serialize<'a>(triples: impl IntoIterator<Item = &'a Triple>) -> String {
    let mut lines: Vec<_> = triples
        .into_iter()
        .map(|triple| format!("{triple} .\n"))
        .collect();
    lines.sort_unstable();
    lines.concat()
}

pub(super) fn blank_nodes(triple: TripleRef<'_>) -> impl Iterator<Item = BlankNodeRef<'_>> {
    let subject = match triple.subject {
        NamedOrBlankNodeRef::BlankNode(node) => Some(node),
        NamedOrBlankNodeRef::NamedNode(_) => None,
    };
    let object = match triple.object {
        TermRef::BlankNode(node) => Some(node),
        _ => None,
    };
    [subject, object].into_iter().flatten()
}

pub(super) fn relabel<'a>(
    triple: TripleRef<'a>,
    map: impl Fn(BlankNodeRef<'a>) -> Option<BlankNodeRef<'a>>,
) -> Option<TripleRef<'a>> {
    let mut triple = triple;
    if let NamedOrBlankNodeRef::BlankNode(node) = triple.subject {
        triple.subject = map(node)?.into();
    }
    if let TermRef::BlankNode(node) = triple.object {
        triple.object = map(node)?.into();
    }
    Some(triple)
}

type Incidence<'a> = HashMap<BlankNodeRef<'a>, Vec<TripleRef<'a>>>;
type Signature = Vec<String>;

fn incidence(graph: &HashSet<Triple>) -> Incidence<'_> {
    let mut nodes: Incidence = HashMap::new();
    for triple in graph {
        let triple = triple.as_ref();
        let mut blank_nodes = blank_nodes(triple);
        if let Some(first) = blank_nodes.next() {
            nodes.entry(first).or_default().push(triple);
            if let Some(second) = blank_nodes.next()
                && first != second
            {
                nodes.entry(second).or_default().push(triple);
            }
        }
    }
    // Search charges each attempted triple. Use a stable order so early
    // rejection and budget exhaustion do not depend on hash iteration.
    for triples in nodes.values_mut() {
        triples.sort_by_cached_key(TripleRef::to_string);
    }
    nodes
}

// Group blank nodes by incident triples, with labels removed and self-loops
// retained. A matching still has to preserve every triple in the final graph.
fn signature(node: BlankNodeRef<'_>, triples: &[TripleRef<'_>]) -> Signature {
    let mut signature: Vec<_> = triples
        .iter()
        .map(|triple| {
            relabel(*triple, |other| {
                Some(BlankNodeRef::new_unchecked(if other == node {
                    "self"
                } else {
                    "other"
                }))
            })
            .expect("every blank node has a replacement")
            .to_string()
        })
        .collect();
    signature.sort_unstable();
    signature
}

fn equivalent(left: &HashSet<Triple>, right: &HashSet<Triple>) -> Result<bool, Failure> {
    if left.len() != right.len() {
        return Ok(false);
    }
    let named = |triple: &&Triple| blank_nodes(triple.as_ref()).next().is_none();
    if left.iter().filter(named).count() != right.iter().filter(named).count()
        || left
            .iter()
            .filter(named)
            .any(|triple| !right.contains(triple))
    {
        return Ok(false);
    }
    equivalent_blank_components(left, right, MAX_ISOMORPHISM_STEPS)
}

struct BlankComponent<'a> {
    nodes: Vec<BlankNodeRef<'a>>,
    triples: HashSet<TripleRef<'a>>,
}

type ComponentGroups<'a, 'b> = BTreeMap<Vec<&'b Signature>, Vec<BlankComponent<'a>>>;

fn blank_components<'a, 'b>(
    incidence: &Incidence<'a>,
    signatures: &'b HashMap<BlankNodeRef<'a>, Signature>,
) -> ComponentGroups<'a, 'b> {
    let mut roots: Vec<_> = incidence.keys().copied().collect();
    roots.sort_unstable_by_key(|node| node.as_str());
    let mut visited = HashSet::new();
    let mut groups = BTreeMap::new();
    for root in roots {
        if !visited.insert(root) {
            continue;
        }
        let mut nodes = Vec::new();
        let mut triples = HashSet::new();
        let mut pending = vec![root];
        while let Some(node) = pending.pop() {
            nodes.push(node);
            for &triple in &incidence[&node] {
                triples.insert(triple);
                pending.extend(blank_nodes(triple).filter(|other| visited.insert(*other)));
            }
        }
        nodes.sort_unstable_by_key(|node| node.as_str());
        let mut key: Vec<_> = nodes.iter().map(|node| &signatures[node]).collect();
        key.sort_unstable();
        groups
            .entry(key)
            .or_insert_with(Vec::new)
            .push(BlankComponent { nodes, triples });
    }
    groups
}

fn signatures<'a>(incidence: &Incidence<'a>) -> HashMap<BlankNodeRef<'a>, Signature> {
    incidence
        .iter()
        .map(|(&node, triples)| (node, signature(node, triples)))
        .collect()
}

pub(super) fn equivalent_blank_components(
    left: &HashSet<Triple>,
    right: &HashSet<Triple>,
    mut budget: usize,
) -> Result<bool, Failure> {
    if left.len() != right.len() {
        return Ok(false);
    }
    // Named statements already match. If the identity mapping also
    // preserves the blank statements, no matching search is necessary.
    if left
        .iter()
        .filter(|triple| blank_nodes(triple.as_ref()).next().is_some())
        .all(|triple| right.contains(triple))
    {
        return Ok(true);
    }
    let left = incidence(left);
    let right = incidence(right);
    if left.len().max(right.len()) > MAX_BLANK_NODES {
        return Err(rdf_limit());
    }
    if left.len() != right.len() {
        return Ok(false);
    }
    let left_signatures = signatures(&left);
    let right_signatures = signatures(&right);
    let left_groups = blank_components(&left, &left_signatures);
    let right_groups = blank_components(&right, &right_signatures);
    if !left_groups
        .iter()
        .map(|(key, components)| (key, components.len()))
        .eq(right_groups
            .iter()
            .map(|(key, components)| (key, components.len())))
    {
        return Ok(false);
    }
    // Isomorphic components are interchangeable. Remove one matching
    // component at a time so any extra copy still changes the graph.
    for ((_, left_components), (_, mut right_components)) in
        left_groups.into_iter().zip(right_groups)
    {
        for component in left_components {
            let mut matched = None;
            for (index, candidate) in right_components.iter().enumerate() {
                if match_component(
                    &component,
                    candidate,
                    &left,
                    &left_signatures,
                    &right_signatures,
                    &mut budget,
                )? {
                    matched = Some(index);
                    break;
                }
            }
            let Some(index) = matched else {
                return Ok(false);
            };
            right_components.remove(index);
        }
    }
    Ok(true)
}

fn match_component<'a>(
    left: &BlankComponent<'a>,
    right: &BlankComponent<'a>,
    left_incidence: &Incidence<'a>,
    left_signatures: &HashMap<BlankNodeRef<'a>, Signature>,
    right_signatures: &HashMap<BlankNodeRef<'a>, Signature>,
    budget: &mut usize,
) -> Result<bool, Failure> {
    if left.triples.len() != right.triples.len() {
        return Ok(false);
    }
    let mut buckets: HashMap<&Signature, Vec<_>> = HashMap::new();
    for &node in &right.nodes {
        buckets
            .entry(&right_signatures[&node])
            .or_default()
            .push(node);
    }
    let mut assignments: Vec<_> = left
        .nodes
        .iter()
        .map(|&node| Assignment {
            node,
            triples: &left_incidence[&node],
            candidates: &buckets[&left_signatures[&node]],
        })
        .collect();
    assignments.sort_unstable_by_key(|assignment| {
        (
            assignment.candidates.len(),
            std::cmp::Reverse(assignment.triples.len()),
            assignment.node.as_str(),
        )
    });
    Isomorphism {
        right: &right.triples,
        mapping: HashMap::new(),
        occupied: HashSet::new(),
        budget,
    }
    .search(&connected_order(assignments))
}

struct Assignment<'a, 'b> {
    node: BlankNodeRef<'a>,
    triples: &'b [TripleRef<'a>],
    candidates: &'b [BlankNodeRef<'a>],
}

// Use the most selective node to begin each blank-node component. Walking
// adjacent nodes makes mapped triples constrain each choice immediately,
// even when many nodes in a list have identical local signatures.
fn connected_order<'a, 'b>(assignments: Vec<Assignment<'a, 'b>>) -> Vec<Assignment<'a, 'b>> {
    let ranks: HashMap<_, _> = assignments
        .iter()
        .enumerate()
        .map(|(rank, assignment)| (assignment.node, rank))
        .collect();
    let mut unordered: Vec<_> = assignments.into_iter().map(Some).collect();
    let mut ordered = Vec::with_capacity(unordered.len());
    let mut next = Vec::new();
    for root in 0..unordered.len() {
        next.push(root);
        while let Some(rank) = next.pop() {
            if let Some(assignment) = unordered[rank].take() {
                let mut adjacent: Vec<_> = assignment
                    .triples
                    .iter()
                    .flat_map(|triple| blank_nodes(*triple))
                    .map(|node| ranks[&node])
                    .filter(|&rank| unordered[rank].is_some())
                    .collect();
                adjacent.sort_unstable_by(|a, b| b.cmp(a));
                adjacent.dedup();
                next.extend(adjacent);
                ordered.push(assignment);
            }
        }
    }
    ordered
}

pub(super) fn triple_bytes(triple: TripleRef<'_>) -> usize {
    let subject = match triple.subject {
        NamedOrBlankNodeRef::NamedNode(node) => node.as_str().len(),
        NamedOrBlankNodeRef::BlankNode(node) => node.as_str().len(),
    };
    let object = match triple.object {
        TermRef::NamedNode(iri) => iri.as_str().len(),
        TermRef::BlankNode(node) => node.as_str().len(),
        TermRef::Literal(literal) => {
            literal.value().len()
                + literal.datatype().as_str().len()
                + literal.language().map_or(0, str::len)
        }
    };
    subject + triple.predicate.as_str().len() + object
}

struct Isomorphism<'a, 'b> {
    right: &'b HashSet<TripleRef<'a>>,
    mapping: HashMap<BlankNodeRef<'a>, BlankNodeRef<'a>>,
    occupied: HashSet<BlankNodeRef<'a>>,
    budget: &'b mut usize,
}

impl<'a> Isomorphism<'a, '_> {
    fn charge(&mut self, term_bytes: usize) -> Result<(), Failure> {
        // Bound hashing of expanded IRIs and long literal values during search.
        *self.budget = self
            .budget
            .checked_sub(1 + term_bytes / 128)
            .ok_or_else(rdf_limit)?;
        Ok(())
    }

    fn search(&mut self, remaining: &[Assignment<'a, '_>]) -> Result<bool, Failure> {
        let Some((assignment, remaining)) = remaining.split_first() else {
            return Ok(true);
        };
        for &candidate in assignment.candidates {
            self.charge(assignment.node.as_str().len() + candidate.as_str().len())?;
            if !self.occupied.insert(candidate) {
                continue;
            }
            self.mapping.insert(assignment.node, candidate);
            let mut consistent = true;
            for &triple in assignment.triples {
                self.charge(blank_nodes(triple).map(|node| node.as_str().len()).sum())?;
                if let Some(mapped) = relabel(triple, |node| self.mapping.get(&node).copied()) {
                    self.charge(triple_bytes(mapped))?;
                    if !self.right.contains(&mapped) {
                        consistent = false;
                        break;
                    }
                }
            }
            if consistent && self.search(remaining)? {
                return Ok(true);
            }
            self.mapping.remove(&assignment.node);
            self.occupied.remove(&candidate);
        }
        Ok(false)
    }
}
