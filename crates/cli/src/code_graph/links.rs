//! Reviewed symbol links are local graph assertions. Specification imports
//! resolve inside the checkout and are never fetched.

use super::{
    LANGUAGES, Modules, NS, Path, Result, contextual, hash, literal, ontology, read_limited,
    symbols,
};
use oxrdf::{NamedOrBlankNode, Term};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
};

pub(super) const DIR: &str = "links";
pub(super) const INPUT_BYTES: usize = 1_048_576;
const TX: &str = "urn:tixology:repo:";
const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
const IMPORTS: &str = "http://www.w3.org/2002/07/owl#imports";
const ONTOLOGY_URL: &str = "https://github.com/Epiphytic/tixology/blob/main/docs/ontology";
const SPEC: &str = "docs/ontology/specification";
const SPEC_IMPORT: &str =
    "https://github.com/Epiphytic/tixology/blob/main/docs/ontology/specification/";

#[derive(Clone, Copy, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
enum Relationship {
    Implementation,
    Test,
    Documentation,
}

impl Relationship {
    const ALL: [Self; 3] = [Self::Implementation, Self::Test, Self::Documentation];

    fn fields(self) -> (&'static str, &'static str) {
        match self {
            Self::Implementation => ("implementation", "implementedBySymbol"),
            Self::Test => ("test", "verifiedBySymbol"),
            Self::Documentation => ("documentation", "documentedBySymbol"),
        }
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Item {
    capability: String,
    path: String,
    relationship: Relationship,
    scheme: String,
    target: String,
    contract: String,
    reviewer_evidence: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u32,
    mappings: Vec<Item>,
}

fn parse(raw: &[u8]) -> Result<Vec<Item>> {
    let first = raw.iter().find(|&&byte| !b" \t\r\n".contains(&byte));
    if first == Some(&b'[') && serde_json::from_slice::<[serde::de::IgnoredAny; 0]>(raw).is_ok() {
        return Ok(Vec::new());
    }
    if first != Some(&b'{') {
        return Err("reviewed mapping must be a versioned object or an empty array".into());
    }
    let document: Document =
        serde_json::from_slice(raw).map_err(|e| contextual(e, super::REVIEWED_LINKS))?;
    if document.version != 1 {
        return Err(format!(
            "unsupported reviewed mapping version {}",
            document.version
        ));
    }
    Ok(document.mappings)
}

fn specification(root: &Path) -> Result<(BTreeSet<String>, super::Files)> {
    let mut sources = super::Files::new();
    let mut pending = BTreeSet::from([format!("{SPEC}.ttl")]);
    let mut seen = BTreeSet::new();
    let mut capabilities = BTreeSet::new();
    let capability_type =
        Term::NamedNode(oxrdf::NamedNode::new_unchecked(format!("{TX}Capability")));
    while let Some(path) = pending.pop_first() {
        if !seen.insert(path.clone()) {
            continue;
        }
        let raw = read_limited(root, &path, INPUT_BYTES)?;
        for triple in oxttl::TurtleParser::new().for_slice(&raw) {
            let triple = triple.map_err(|e| contextual(e, &path))?;
            if triple.predicate.as_str() == RDF_TYPE
                && triple.object == capability_type
                && let NamedOrBlankNode::NamedNode(name) = triple.subject
                && name.as_str().starts_with(TX)
                && name.as_str() != TX
            {
                capabilities.insert(name.into_string());
            } else if triple.predicate.as_str() == IMPORTS {
                let name = match &triple.object {
                    Term::NamedNode(iri) => iri
                        .as_str()
                        .strip_prefix(SPEC_IMPORT)
                        .and_then(|p| p.strip_suffix(".ttl")),
                    _ => None,
                };
                let name = name
                    .filter(|name| {
                        !name.is_empty()
                            && !name.starts_with('.')
                            && name
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                    })
                    .ok_or_else(|| {
                        format!("{path}: invalid specification import {}", triple.object)
                    })?;
                let imported = format!("{SPEC}/{name}.ttl");
                if !seen.contains(&imported) {
                    pending.insert(imported);
                }
                if seen.len() + pending.len() > 256 {
                    return Err("repository specification import limit exceeded".into());
                }
            }
        }
        sources.insert(path, raw);
    }
    Ok((capabilities, sources))
}

struct Resolved<'a> {
    capability: String,
    relation: Relationship,
    review: symbols::ReviewedMapping,
    symbol: &'a symbols::Symbol,
}

fn resolve<'a>(
    items: Vec<Item>,
    capabilities: &BTreeSet<String>,
    inventory: &'a symbols::Inventory,
) -> Result<Vec<Resolved<'a>>> {
    let mut resolved = Vec::new();
    let mut seen = BTreeSet::new();
    for item in items {
        if [
            &item.capability,
            &item.path,
            &item.scheme,
            &item.target,
            &item.contract,
            &item.reviewer_evidence,
        ]
        .iter()
        .any(|field| field.trim().is_empty())
        {
            return Err("empty field in reviewed mapping".into());
        }
        if !capabilities.contains(&item.capability) {
            return Err(format!("unknown capability {:?}", item.capability));
        }
        let label = format!("{} {}", item.capability, item.target);
        if !seen.insert((
            item.capability.clone(),
            item.relationship,
            item.target.clone(),
        )) {
            return Err(format!("duplicate mapping: {label}"));
        }
        let review = symbols::ReviewedMapping {
            scheme: item.scheme,
            target: symbols::Id(item.target),
            contract: item.contract,
            reviewer_evidence: item.reviewer_evidence,
        };
        let status = inventory.review(&review);
        if status != symbols::ReviewStatus::Current {
            return Err(format!("{label}: {status:?}"));
        }
        let symbol = inventory
            .symbols
            .iter()
            .find(|s| s.id == review.target)
            .unwrap();
        if symbol.path != item.path {
            return Err(format!(
                "{label}: path mismatch, expected {:?}, indexed {:?}",
                item.path, symbol.path
            ));
        }
        resolved.push(Resolved {
            capability: item.capability,
            relation: item.relationship,
            review,
            symbol,
        });
    }
    resolved.sort_by(|a, b| {
        (&a.capability, a.relation, &a.symbol.id).cmp(&(&b.capability, b.relation, &b.symbol.id))
    });
    Ok(resolved)
}

fn write_coverage(graph: &mut String, rows: &[Resolved<'_>]) {
    let mut counts = BTreeMap::<_, usize>::new();
    for row in rows {
        let language = match row.symbol.kind {
            symbols::Kind::Rust(_) => "rust",
            symbols::Kind::Heading(_) => "markdown",
            _ => "python",
        };
        *counts
            .entry((&row.capability, language, row.relation))
            .or_default() += 1;
    }
    let capabilities: BTreeSet<_> = rows.iter().map(|r| &r.capability).collect();
    for capability in capabilities {
        for language in LANGUAGES {
            for relation in Relationship::ALL {
                let (kind, _) = relation.fields();
                let count = counts
                    .get(&(capability, language, relation))
                    .copied()
                    .unwrap_or(0);
                let id = hash(&format!("{capability}\0{language}\0{kind}"));
                let row = format!("{NS}coverage/{id}");
                writeln!(graph, "<{capability}> code:coverageRow <{row}> .\n<{row}> code:coverageLanguage \"{language}\" ; code:coverageRelationship \"{kind}\" ; code:mappedSymbolCount {count} .").unwrap();
            }
        }
    }
}

fn write_references(graph: &mut String, inventory: &symbols::Inventory, rows: &[Resolved<'_>]) {
    let mut outgoing = BTreeMap::<_, BTreeSet<_>>::new();
    let mut known = BTreeMap::new();
    for symbol in &inventory.symbols {
        let valid = !symbol.ambiguous && symbol.facets.iter().any(|f| !f.incomplete);
        known
            .entry(&symbol.id)
            .and_modify(|valid| *valid = false)
            .or_insert(valid);
    }
    for edge in &inventory.edges {
        if let (Some(source), symbols::Endpoint::Symbol(target)) = (&edge.source, &edge.endpoint)
            && matches!(
                edge.kind,
                symbols::EdgeKind::Parent | symbols::EdgeKind::Reference
            )
            && known.get(source) == Some(&true)
            && known.get(target) == Some(&true)
        {
            outgoing
                .entry(source)
                .or_default()
                .insert((target, edge.kind));
        }
    }
    let mut pending = rows.iter().map(|row| &row.symbol.id).collect::<Vec<_>>();
    let mut seen = BTreeSet::new();
    let mut references = BTreeSet::new();
    while let Some(source) = pending.pop() {
        if seen.insert(source)
            && let Some(edges) = outgoing.get(source)
        {
            for &(target, kind) in edges {
                pending.push(target);
                if kind == symbols::EdgeKind::Reference {
                    references.insert((source, target));
                }
            }
        }
    }
    for (source, target) in references {
        writeln!(
            graph,
            "<{NS}symbol/{}> code:referencesSymbol <{NS}symbol/{}> .",
            source.0, target.0
        )
        .unwrap();
    }
}

#[derive(Default, PartialEq, Eq)]
pub(super) struct Inputs {
    items: Vec<Item>,
    capabilities: BTreeSet<String>,
    sources: super::Files,
}

pub(super) fn inputs(root: &Path, files: &super::Files) -> Result<Inputs> {
    let Some(raw) = files.get(super::REVIEWED_LINKS) else {
        return Ok(Inputs::default());
    };
    let items = parse(raw)?;
    if items.is_empty() {
        return Ok(Inputs::default());
    }
    let (capabilities, sources) = specification(root)?;
    Ok(Inputs {
        items,
        capabilities,
        sources,
    })
}

pub(super) fn add(
    inputs: &Inputs,
    inventory: &symbols::Inventory,
    output: &mut Modules,
) -> Result<()> {
    if inputs.items.is_empty() {
        return Ok(());
    }
    let rows = resolve(inputs.items.clone(), &inputs.capabilities, inventory)?;
    let iri = format!("{NS}{DIR}");
    let mut graph = ontology(&iri);
    // Reuse the captured specification bytes that are rechecked before publication.
    let linked: BTreeSet<_> = rows.iter().map(|row| row.capability.as_str()).collect();
    let mut labels = BTreeMap::<_, String>::new();
    for raw in inputs.sources.values() {
        for triple in oxttl::TurtleParser::new().for_slice(raw) {
            let triple = triple.map_err(|err| err.to_string())?;
            if triple.predicate.as_str() == "http://www.w3.org/2000/01/rdf-schema#label"
                && let (NamedOrBlankNode::NamedNode(name), Term::Literal(label)) =
                    (triple.subject, triple.object)
                && linked.contains(name.as_str())
                && !label.value().is_empty()
            {
                let text = label.value();
                let text = &text[..text.floor_char_boundary(super::SIGNATURE_BYTES)];
                let entry = labels
                    .entry(name.into_string())
                    .or_insert_with(|| text.into());
                if text < entry.as_str() {
                    *entry = text.into();
                }
            }
        }
    }
    for (capability, label) in labels {
        writeln!(
            graph,
            "<{capability}> code:capabilityLabel {} .",
            literal(&label)
        )
        .unwrap();
    }
    for row in &rows {
        let capability = &row.capability;
        let (kind, predicate) = row.relation.fields();
        let id = &row.symbol.id.0;
        let target = format!("{NS}symbol/{id}");
        let review = format!(
            "{NS}reviewedMapping/{}",
            hash(&format!("{capability}\0{kind}\0{id}"))
        );
        writeln!(graph, "<{capability}> code:{predicate} <{target}> ; code:reviewedMapping <{review}> .\n<{review}> code:relationship \"{kind}\" ; code:targetSymbol <{target}> ; code:contract {} ; code:reviewerEvidence {} .", literal(&row.review.contract), literal(&row.review.reviewer_evidence)).unwrap();
    }
    write_coverage(&mut graph, &rows);
    write_references(&mut graph, inventory, &rows);
    writeln!(
        output.get_mut("index.ttl").unwrap(),
        "<{NS}index> owl:imports <{iri}> ; code:capabilityLinks <{iri}> ; code:repositorySpecification <{TX}specification> ; code:repositoryVocabulary <{ONTOLOGY_URL}/vocabulary.ttl> ."
    ).unwrap();
    output.insert(format!("{DIR}/index.ttl"), graph);
    Ok(())
}
