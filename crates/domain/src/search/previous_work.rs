use std::collections::{BTreeMap, BTreeSet};

use oxrdf::{Literal, NamedNodeRef, Term};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    Failure, Operation,
    imports::knowledge_graph::{KnowledgeAssertion, KnowledgeGraph, work_limit},
    knowledge_policy::{valid_capability, valid_label, valid_repo_path},
    validate_id,
};

mod records;
use records::RecordScope;

const DEFAULT_DEPTH: u8 = 4;
const MAX_DEPTH: u8 = 4;
const MAX_ENTITIES: usize = 256;
const MAX_ASSERTIONS: usize = 1024;
const MAX_BYTES: usize = 256 * 1024;
const REPO: &str = "urn:tixology:repo:";
const CODE: &str = "https://tixology.dev/ontology/code/";
const TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
const LABEL: &str = "http://www.w3.org/2000/01/rdf-schema#label";
const COMMENT: &str = "http://www.w3.org/2000/01/rdf-schema#comment";

const RELATIONS: &[&str] = &[
    "urn:tixology:repo:partOf",
    "urn:tixology:repo:affects",
    "urn:tixology:repo:recordedIn",
    "urn:tixology:repo:follows",
    "urn:tixology:repo:supersedes",
    "urn:tixology:repo:includes",
    "urn:tixology:repo:renamedFrom",
    "https://tixology.dev/ontology/code/physicalMemberOf",
    "https://tixology.dev/ontology/code/implementedBySymbol",
    "https://tixology.dev/ontology/code/verifiedBySymbol",
    "https://tixology.dev/ontology/code/documentedBySymbol",
];
const METADATA: &[&str] = &[
    TYPE,
    LABEL,
    COMMENT,
    "urn:tixology:repo:file",
    "urn:tixology:repo:component",
    "urn:tixology:repo:implementedBy",
    "urn:tixology:repo:verifiedBy",
    "urn:tixology:repo:evidence",
    "urn:tixology:repo:url",
    "urn:tixology:repo:mergeCommit",
    "urn:tixology:repo:state",
    "https://tixology.dev/ontology/code/physicalPath",
    "https://tixology.dev/ontology/code/label",
];

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SelectorKind {
    File,
    Component,
    Capability,
    Ticket,
    Phase,
    ErrorSignature,
    Symbol,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Selector {
    pub(crate) kind: SelectorKind,
    pub(crate) value: String,
    pub(crate) file: Option<String>,
}

impl Selector {
    fn validate(&self) -> Result<(), Failure> {
        let valid = match self.kind {
            SelectorKind::File => valid_repo_path(&self.value, false),
            SelectorKind::Capability => valid_capability(&self.value),
            SelectorKind::Ticket | SelectorKind::Phase => validate_id(&self.value).is_ok(),
            SelectorKind::Symbol => {
                valid_label(&self.value) && !self.value.chars().any(char::is_whitespace)
            }
            SelectorKind::Component | SelectorKind::ErrorSignature => valid_label(&self.value),
        } && self
            .file
            .as_deref()
            .is_none_or(|file| self.kind == SelectorKind::Symbol && valid_repo_path(file, false));
        if !valid {
            return Err(Failure::bad_request("invalid previous work selector"));
        }
        Ok(())
    }

    fn seed_predicates(&self) -> &[&str] {
        match self.kind {
            SelectorKind::File => &[
                "urn:tixology:repo:file",
                "https://tixology.dev/ontology/code/physicalPath",
            ],
            SelectorKind::Component => &["urn:tixology:repo:component"],
            SelectorKind::Ticket => &["urn:tixology:repo:workItem"],
            SelectorKind::Phase => &["urn:tixology:repo:phase"],
            SelectorKind::ErrorSignature => &["urn:tixology:repo:errorSignature"],
            SelectorKind::Symbol => &[
                "https://tixology.dev/ontology/code/label",
                "https://tixology.dev/ontology/code/qualifiedName",
            ],
            SelectorKind::Capability => &[],
        }
    }
}

#[derive(Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Resolution {
    Matched,
    NotFound,
    Ambiguous,
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum View {
    #[default]
    All,
    History,
    Decisions,
}

impl View {
    fn includes(self, kind: &str) -> bool {
        match self {
            Self::All => true,
            Self::History => matches!(
                kind,
                "decision" | "attempt" | "fix" | "change" | "pull_request" | "comment"
            ),
            Self::Decisions => kind == "decision",
        }
    }
}

#[derive(Serialize)]
pub(crate) struct PreviousWork {
    pub(crate) resolution: Resolution,
    pub(crate) complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) incomplete_reason: Option<&'static str>,
    pub(crate) truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) next_offset: Option<u32>,
    pub(crate) items: Vec<WorkItem>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) candidates: Vec<SymbolCandidate>,
}

#[derive(Serialize)]
pub(crate) struct WorkItem {
    pub id: String,
    pub kind: &'static str,
    pub distance: u8,
    pub title: Option<String>,
    pub summary: Option<String>,
    pub applicability: Value,
    pub evidence: BTreeSet<Evidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification: Option<String>,
}

#[derive(Clone, Ord, PartialOrd, Eq, PartialEq, Serialize)]
pub(crate) struct Evidence {
    pub(crate) url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) revision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) start_line: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) end_line: Option<u32>,
}

impl Evidence {
    fn reference(url: String) -> Self {
        Self {
            url,
            file: None,
            revision: None,
            start_line: None,
            end_line: None,
        }
    }

    fn linked(url: &str) -> Option<Self> {
        let Some((file, revision, fragment)) = github_file(url) else {
            return (!url.starts_with("https://github.com/")
                || !url.contains("/blob/")
                || !url.contains("#L"))
            .then(|| Self::reference(url.to_owned()));
        };
        let (start_line, end_line) = if let Some(fragment) = fragment.filter(|f| f.starts_with('L'))
        {
            let (start, end) = fragment.split_once('-').unwrap_or((fragment, fragment));
            let line = |part: &str| {
                part.strip_prefix('L')?
                    .parse::<u32>()
                    .ok()
                    .filter(|n| *n > 0)
            };
            let (start, end) = (line(start)?, line(end)?);
            if !git_oid(revision) || end < start {
                return None;
            }
            (Some(start), Some(end))
        } else {
            (None, None)
        };
        Some(Self {
            url: url.to_owned(),
            file: Some(file.to_owned()),
            revision: git_oid(revision).then(|| revision.to_owned()),
            start_line,
            end_line,
        })
    }
}

fn git_oid(revision: &str) -> bool {
    matches!(revision.len(), 40 | 64) && revision.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn github_file(url: &str) -> Option<(&str, &str, Option<&str>)> {
    let mut parts = url.strip_prefix("https://github.com/")?.splitn(4, '/');
    parts.next()?;
    parts.next()?;
    if parts.next()? != "blob" {
        return None;
    }
    let (revision, location) = parts.next()?.split_once('/')?;
    let (file, fragment) = location
        .split_once('#')
        .map_or((location, None), |(p, f)| (p, Some(f)));
    valid_repo_path(file, false).then_some((file, revision, fragment))
}

fn parse_term(term: &str) -> Result<Term, Failure> {
    term.parse().map_err(|_| Failure::internal())
}

fn iri_term(iri: &str) -> Result<String, Failure> {
    NamedNodeRef::new(iri)
        .map(|iri| iri.to_string())
        .map_err(|_| Failure::bad_request("invalid previous work IRI"))
}

fn named(term: &str) -> Option<&str> {
    term.strip_prefix('<')?.strip_suffix('>')
}

fn bounded_text(text: &str) -> String {
    const MAX_CHARS: usize = 240;
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    match text.char_indices().nth(MAX_CHARS) {
        Some((index, _)) => format!("{}…", &text[..index]),
        None => text,
    }
}

#[derive(Default)]
struct Entity {
    types: BTreeSet<String>,
    labels: BTreeSet<String>,
    summaries: BTreeSet<String>,
    states: BTreeSet<String>,
    files: BTreeSet<String>,
    components: BTreeSet<String>,
    evidence: BTreeSet<Evidence>,
    sources: BTreeSet<(String, String, i64)>,
    implementation: bool,
}

impl Entity {
    fn record(&mut self, assertion: KnowledgeAssertion) -> Result<(), Failure> {
        let object = parse_term(&assertion.object)?;
        let text = match &object {
            Term::Literal(value) => Some(value.value()),
            _ => None,
        };
        match assertion.predicate.as_str() {
            TYPE => {
                if let Term::NamedNode(iri) = object {
                    self.types.insert(iri.into_string());
                }
            }
            LABEL | "https://tixology.dev/ontology/code/label" => {
                self.labels.extend(text.map(bounded_text));
            }
            COMMENT => self.summaries.extend(text.map(bounded_text)),
            "urn:tixology:repo:state" => self.states.extend(text.map(bounded_text)),
            "urn:tixology:repo:component" => self
                .components
                .extend(text.filter(|s| valid_label(s)).map(str::to_owned)),
            "urn:tixology:repo:file" | "https://tixology.dev/ontology/code/physicalPath" => {
                self.files.extend(
                    text.filter(|file| valid_repo_path(file, false))
                        .map(str::to_owned),
                );
            }
            predicate @ ("urn:tixology:repo:implementedBy"
            | "urn:tixology:repo:verifiedBy"
            | "urn:tixology:repo:evidence"
            | "urn:tixology:repo:url"
            | "urn:tixology:repo:mergeCommit") => {
                if let Term::NamedNode(iri) = object {
                    let iri = iri.as_str();
                    self.files
                        .extend(github_file(iri).map(|(file, _, _)| file.to_owned()));
                    self.evidence.extend(Evidence::linked(iri));
                }
                self.implementation |= predicate == "urn:tixology:repo:implementedBy";
            }
            _ => {}
        }
        self.sources
            .insert((assertion.destination, assertion.source, assertion.version));
        Ok(())
    }

    fn item(self, id: &str, distance: u8) -> Option<WorkItem> {
        let has_type = |name| {
            self.types
                .iter()
                .any(|kind| kind.strip_prefix(REPO) == Some(name))
        };
        let kind = if has_type("Decision") {
            "decision"
        } else if has_type("Attempt") {
            "attempt"
        } else if has_type("Fix") {
            "fix"
        } else if has_type("PullRequest") {
            "pull_request"
        } else if has_type("Change") || has_type("Commit") {
            "change"
        } else if self.implementation {
            "implementation"
        } else if has_type("Capability") {
            "capability"
        } else {
            return None;
        };
        Some(WorkItem {
            id: named(id)?.to_owned(),
            kind,
            distance,
            title: self.labels.into_iter().next(),
            summary: self.summaries.into_iter().next(),
            applicability: json!({"files": self.files, "components": self.components, "sources":
                self.sources.into_iter().map(|(destination, source, version)| json!({
                    "destination": destination, "source": source, "version": version
                })).collect::<Vec<_>>()}),
            evidence: self.evidence,
            status: self.states.into_iter().next(),
            verification: Some("source".into()),
        })
    }
}

#[derive(Serialize)]
pub(crate) struct SymbolCandidate {
    pub(crate) iri: String,
    pub(crate) files: BTreeSet<String>,
}

#[derive(Default)]
struct Budget {
    rows: usize,
    bytes: usize,
}

impl Budget {
    fn charge(&mut self, assertions: &[KnowledgeAssertion]) -> Result<(), Failure> {
        self.rows += assertions.len();
        self.bytes += assertions
            .iter()
            .map(|a| {
                a.subject.len()
                    + a.predicate.len()
                    + a.object.len()
                    + a.destination.len()
                    + a.source.len()
                    + 128
            })
            .sum::<usize>();
        if self.rows > MAX_ASSERTIONS || self.bytes > MAX_BYTES {
            return Err(work_limit());
        }
        Ok(())
    }
}

fn symbols(
    graph: &KnowledgeGraph<'_, '_>,
    roots: &BTreeSet<String>,
    file: Option<&str>,
    budget: &mut Budget,
) -> Result<Vec<SymbolCandidate>, Failure> {
    let rows = graph.adjacent(
        roots,
        &[TYPE, "https://tixology.dev/ontology/code/physicalMemberOf"],
        &[],
    )?;
    budget.charge(&rows)?;
    let mut typed = BTreeSet::new();
    let mut owners = BTreeMap::new();
    for row in rows {
        if row.predicate == TYPE
            && named(&row.object).and_then(|t| t.strip_prefix(CODE)) == Some("Symbol")
        {
            typed.insert(row.subject);
        } else if row.predicate != TYPE && named(&row.object).is_some() {
            owners
                .entry(row.subject)
                .or_insert_with(BTreeSet::new)
                .insert(row.object);
        }
    }
    let owner_ids = owners.values().flatten().cloned().collect::<BTreeSet<_>>();
    let paths = graph.adjacent(
        &owner_ids,
        &["https://tixology.dev/ontology/code/physicalPath"],
        &[],
    )?;
    budget.charge(&paths)?;
    let mut by_owner = BTreeMap::new();
    for path in paths {
        if let Term::Literal(value) = parse_term(&path.object)?
            && valid_repo_path(value.value(), false)
        {
            by_owner
                .entry(path.subject)
                .or_insert_with(BTreeSet::new)
                .insert(value.value().to_owned());
        }
    }
    let mut candidates = Vec::new();
    for symbol in typed {
        let files: BTreeSet<_> = owners
            .get(&symbol)
            .into_iter()
            .flatten()
            .filter_map(|owner| by_owner.get(owner))
            .flatten()
            .cloned()
            .collect();
        if !files.is_empty() && file.is_none_or(|path| files.contains(path)) {
            let iri = named(&symbol).ok_or_else(Failure::internal)?.to_owned();
            candidates.push(SymbolCandidate { iri, files });
        }
    }
    Ok(candidates)
}

fn walk(
    graph: &KnowledgeGraph<'_, '_>,
    mut frontier: BTreeSet<String>,
    depth: u8,
    budget: &mut Budget,
    scope: &mut RecordScope,
) -> Result<Vec<WorkItem>, Failure> {
    let mut seen = BTreeSet::new();
    let mut items = Vec::new();
    for layer in 0..=depth {
        if frontier.is_empty() {
            break;
        }
        seen.extend(frontier.iter().cloned());
        if seen.len() > MAX_ENTITIES {
            return Err(work_limit());
        }
        let expand = layer < depth;
        let outgoing: Vec<_> = METADATA
            .iter()
            .copied()
            .chain(RELATIONS.iter().copied().filter(|_| expand))
            .collect();
        let incoming = if expand { RELATIONS } else { &[] };
        let rows = graph.adjacent(&frontier, &outgoing, incoming)?;
        budget.charge(&rows)?;
        let mut next = BTreeSet::new();
        let mut layer_entities = BTreeMap::<String, Entity>::new();
        for row in rows {
            let from_here = frontier.contains(&row.subject);
            if expand && RELATIONS.contains(&row.predicate.as_str()) {
                let neighbor = if from_here { &row.object } else { &row.subject };
                if named(neighbor).is_some() && !seen.contains(neighbor) {
                    next.insert(neighbor.clone());
                }
            }
            if from_here {
                layer_entities
                    .entry(row.subject.clone())
                    .or_default()
                    .record(row)?;
            }
        }
        for (id, entity) in layer_entities {
            let distance = layer.max(1);
            if distance <= depth {
                scope.add_entity(&id, &entity, distance);
            }
            items.extend(entity.item(&id, layer));
        }
        frontier = next;
    }
    Ok(items)
}

impl Operation<'_> {
    pub(super) fn previous_work(
        &self,
        selector: Selector,
        depth: Option<u8>,
        limit: u16,
        offset: u32,
        view: View,
    ) -> Result<PreviousWork, Failure> {
        selector.validate()?;
        super::validate_limit(limit)?;
        if offset > MAX_ENTITIES as u32 {
            return Err(Failure::bad_request("previous work offset exceeds 256"));
        }
        let depth = depth.unwrap_or(DEFAULT_DEPTH);
        if depth > MAX_DEPTH {
            return Err(Failure::bad_request(
                "previous work depth must be between 0 and 4",
            ));
        }

        let branches = self.read_branches()?;
        let mut scope = RecordScope::new(&selector);
        let mut items = Vec::new();
        if !self.previous_work_anchor(&selector, &branches, depth, view, &mut scope, &mut items)? {
            return Ok(PreviousWork {
                resolution: Resolution::NotFound,
                complete: true,
                incomplete_reason: None,
                truncated: false,
                next_offset: None,
                items,
                candidates: vec![],
            });
        }
        let graph = self.knowledge_graph(branches.clone())?;
        let mut budget = Budget::default();
        let mut roots = if selector.kind == SelectorKind::Capability {
            BTreeSet::from([iri_term(&selector.value)?])
        } else {
            let file = selector.kind == SelectorKind::File;
            let rows = graph.by_object(
                selector.seed_predicates(),
                &Literal::new_simple_literal(&selector.value).to_string(),
                file.then_some(&selector.value),
            )?;
            budget.charge(&rows)?;
            rows.into_iter()
                .filter(|row| {
                    named(&row.subject).is_some()
                        && (!file
                            || !matches!(
                                row.predicate.as_str(),
                                "urn:tixology:repo:implementedBy"
                                    | "urn:tixology:repo:verifiedBy"
                                    | "urn:tixology:repo:evidence"
                            )
                            || named(&row.object)
                                .and_then(github_file)
                                .is_some_and(|(path, _, _)| path == selector.value))
                })
                .map(|row| row.subject)
                .collect()
        };
        if selector.kind == SelectorKind::Ticket {
            roots.insert(iri_term(&format!(
                "urn:tixology:node:{}:{}",
                self.project, selector.value
            ))?);
        }
        if selector.kind == SelectorKind::Symbol {
            let candidates = symbols(&graph, &roots, selector.file.as_deref(), &mut budget)?;
            if candidates.len() > 1 {
                return Ok(PreviousWork {
                    resolution: Resolution::Ambiguous,
                    complete: graph.complete,
                    incomplete_reason: graph.incomplete_reason,
                    truncated: false,
                    next_offset: None,
                    items: vec![],
                    candidates,
                });
            }
            for candidate in &candidates {
                scope.set_symbol_files(&candidate.files);
            }
            roots = candidates
                .iter()
                .map(|candidate| iri_term(&candidate.iri))
                .collect::<Result<_, _>>()?;
            if roots.is_empty() {
                return Ok(PreviousWork {
                    resolution: Resolution::NotFound,
                    complete: graph.complete,
                    incomplete_reason: graph.incomplete_reason,
                    truncated: false,
                    next_offset: None,
                    items: vec![],
                    candidates: vec![],
                });
            }
        }

        items.extend(walk(&graph, roots, depth, &mut budget, &mut scope)?);
        if matches!(view, View::All) {
            self.previous_work_memories(&selector, &branches, &scope, &mut items)?;
        }
        if items.len() > MAX_ENTITIES {
            return Err(work_limit());
        }
        items.retain(|item| view.includes(item.kind));
        items
            .sort_unstable_by(|a, b| (a.distance, a.kind, &a.id).cmp(&(b.distance, b.kind, &b.id)));
        let next = offset + u32::from(limit);
        let next_offset = ((next as usize) < items.len()).then_some(next);
        let items: Vec<_> = items
            .into_iter()
            .skip(offset as usize)
            .take(usize::from(limit))
            .collect();
        let resolution = if items.is_empty() {
            Resolution::NotFound
        } else {
            Resolution::Matched
        };
        Ok(PreviousWork {
            resolution,
            complete: graph.complete,
            incomplete_reason: graph.incomplete_reason,
            truncated: next_offset.is_some(),
            next_offset,
            items,
            candidates: vec![],
        })
    }
}
