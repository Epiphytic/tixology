//! Join extractor evidence with versioned symbol identities.
//!
//! Identities depend on semantic keys and relative paths. A kind, path, or
//! Markdown ancestor change gives a new ID. Reviewed contracts stay separate
//! from extracted documentation. A missing ID means unindexed.

use crate::{
    markdown, python,
    source_range::{SourceRange, SourceRangeError, SourceText},
};
use std::collections::BTreeMap;

use serde::Serialize;
use sha2::{Digest, Sha256};

pub const SCHEME: &str = "tix-symbol-v1";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Id(pub String);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Kind {
    PythonClass,
    PythonFunction,
    PythonMethod,
    Heading(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Span {
    pub start: usize,
    pub end: usize,
    pub coordinates: [[usize; 2]; 2],
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Documentation {
    pub text: String,
    pub span: Option<Span>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Provenance {
    Python,
    Markdown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum EvidenceKind {
    Signature,
    Decorator,
    Label,
    Section,
    LinkDestination,
    LinkDefinition,
    Example,
    ExampleInfo,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Facet {
    pub provenance: Provenance,
    pub documentation: Vec<Documentation>,
    pub ancillary: Vec<(EvidenceKind, Span)>,
    pub signature: Option<String>,
    pub incomplete: bool,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Symbol {
    pub key: Vec<String>,
    pub id: Id,
    pub kind: Kind,
    pub path: String,
    pub range: Span,
    pub label: String,
    pub facets: Vec<Facet>,
    pub ambiguous: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum EdgeKind {
    Parent,
    Reference,
    ImportBinding,
    MarkdownLink,
    Unresolved,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Unresolved {
    Ambiguous,
    Dynamic,
    Unindexed,
    LiteralLink,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Endpoint {
    Symbol(Id),
    Import {
        level: usize,
        module: String,
        name: Option<String>,
        alias: Option<String>,
    },
    Unresolved {
        reason: Unresolved,
        value: String,
    },
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Edge {
    pub path: String,
    pub source: Option<Id>,
    pub range: Span,
    pub kind: EdgeKind,
    pub endpoint: Endpoint,
    pub provenance: Provenance,
    pub ancillary: Vec<(EvidenceKind, Span)>,
}

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct Inventory {
    pub symbols: Vec<Symbol>,
    pub edges: Vec<Edge>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ReviewedMapping {
    pub scheme: String,
    pub target: Id,
    pub contract: String,
    pub reviewer_evidence: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReviewStatus {
    Current,
    OutdatedScheme,
    InvalidTarget,
    Ambiguous,
    Unindexed,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    InvalidPath,
    MissingSource,
    InvalidUtf8,
    InvalidSpan(SourceRangeError),
    CoordinateMismatch,
    InvalidIndex,
}

pub struct SourceFile<'a> {
    path: &'a str,
    source: &'a str,
    text: SourceText<'a>,
}

type Key = Vec<String>;
type Target = (Endpoint, Option<Key>);

impl<'a> SourceFile<'a> {
    pub fn new(path: &'a str, bytes: Option<&'a [u8]>) -> Result<Self, Error> {
        if path.contains(['\\', ':', '\0']) || path.split('/').any(|p| matches!(p, "" | "." | ".."))
        {
            return Err(Error::InvalidPath);
        }
        let source = std::str::from_utf8(bytes.ok_or(Error::MissingSource)?)
            .map_err(|_| Error::InvalidUtf8)?;
        Ok(Self {
            path,
            source,
            text: SourceText::new(source),
        })
    }

    fn span(&self, bytes: &std::ops::Range<usize>, expected: SourceRange) -> Result<Span, Error> {
        let actual = self
            .text
            .range(bytes.start, bytes.end)
            .map_err(Error::InvalidSpan)?;
        if actual != expected {
            return Err(Error::CoordinateMismatch);
        }
        Ok(Span {
            start: bytes.start,
            end: bytes.end,
            coordinates: [
                [actual.start.line, actual.start.column],
                [actual.end.line, actual.end.column],
            ],
        })
    }

    fn raw(&self, span: Span) -> &'a str {
        &self.source[span.start..span.end]
    }

    fn key(&self, language: &str) -> Key {
        vec![language.into(), self.path.into()]
    }

    fn candidate(&self, kind: Kind, range: Span, label: String, key: Key, facet: Facet) -> Symbol {
        let kind_key = match kind {
            Kind::PythonClass => "class".into(),
            Kind::PythonFunction => "function".into(),
            Kind::PythonMethod => "method".into(),
            Kind::Heading(level) => format!("heading:{level}"),
        };
        let mut hash = Sha256::new();
        for value in [SCHEME, self.path, &kind_key]
            .into_iter()
            .chain(key.iter().map(String::as_str))
        {
            hash.update((value.len() as u64).to_be_bytes());
            hash.update(value.as_bytes());
        }
        Symbol {
            key,
            id: Id(hex::encode(hash.finalize())),
            kind,
            path: self.path.into(),
            range,
            label,
            facets: vec![facet],
            ambiguous: false,
        }
    }

    fn edge(
        &self,
        source: Option<Id>,
        range: Span,
        kind: EdgeKind,
        target: Target,
        provenance: &Provenance,
    ) -> (Edge, Option<Key>) {
        (
            Edge {
                path: self.path.into(),
                source,
                range,
                kind,
                endpoint: target.0,
                provenance: provenance.clone(),
                ancillary: Vec::new(),
            },
            target.1,
        )
    }

    fn documentation(&self, span: Span) -> Documentation {
        Documentation {
            text: self.raw(span).into(),
            span: Some(span),
        }
    }
}

macro_rules! checked {
    ($file:expr, $span:expr) => {{
        let span = $span;
        $file.span(&span.bytes, span.coordinates)
    }};
}

impl Facet {
    fn new(provenance: Provenance) -> Self {
        Self {
            provenance,
            documentation: Vec::new(),
            ancillary: Vec::new(),
            signature: None,
            incomplete: false,
        }
    }
}

fn unresolved(reason: Unresolved, value: &str) -> Target {
    (
        Endpoint::Unresolved {
            reason,
            value: value.into(),
        },
        None,
    )
}

fn binding(key: Key, value: &str, reason: Unresolved) -> Target {
    let (endpoint, _) = unresolved(reason, value);
    (endpoint, Some(key))
}

#[derive(Default)]
pub struct Builder {
    symbols: Vec<Symbol>,
    edges: Vec<(Edge, Option<Key>)>,
}

impl Builder {
    fn append(&mut self, capture: Self) {
        self.symbols.extend(capture.symbols);
        self.edges.extend(capture.edges);
    }

    fn owner(&self, index: Option<usize>) -> Result<Option<&Symbol>, Error> {
        index
            .map(|i| self.symbols.get(i).ok_or(Error::InvalidIndex))
            .transpose()
    }

    fn parent(
        &mut self,
        file: &SourceFile<'_>,
        child: &Symbol,
        owner: Option<usize>,
        provenance: &Provenance,
    ) -> Result<(), Error> {
        if let Some(parent) = self.owner(owner)? {
            let target = binding(parent.key.clone(), &parent.label, Unresolved::Unindexed);
            self.edges.push(file.edge(
                Some(child.id.clone()),
                child.range,
                EdgeKind::Parent,
                target,
                provenance,
            ));
        }
        Ok(())
    }

    pub fn add_markdown(
        &mut self,
        file: &SourceFile<'_>,
        doc: &markdown::Markdown<'_>,
    ) -> Result<(), Error> {
        let mut capture = Self::default();
        let provenance = Provenance::Markdown;
        for heading in &doc.headings {
            let range = checked!(file, &heading.heading)?;
            let label = checked!(file, &heading.label)?;
            let section = checked!(file, &heading.section)?;
            let parent = capture.owner(heading.parent)?;
            let mut key = parent.map_or_else(|| file.key("markdown"), |p| p.key.clone());
            key.push(file.raw(label).into());
            let mut facet = Facet::new(provenance.clone());
            facet.ancillary = vec![
                (EvidenceKind::Label, label),
                (EvidenceKind::Section, section),
            ];
            let candidate = file.candidate(
                Kind::Heading(heading.level),
                range,
                file.raw(label).into(),
                key,
                facet,
            );
            capture.parent(file, &candidate, heading.parent, &provenance)?;
            capture.symbols.push(candidate);
        }
        for prose in &doc.prose {
            let span = checked!(file, &prose.span)?;
            if let Some(i) = prose.section {
                let symbol = capture.symbols.get_mut(i).ok_or(Error::InvalidIndex)?;
                symbol.facets[0]
                    .documentation
                    .push(file.documentation(span));
            }
        }
        for example in &doc.examples {
            let span = checked!(file, &example.span)?;
            let info = checked!(file, &example.info)?;
            if let Some(i) = example.section {
                let symbol = capture.symbols.get_mut(i).ok_or(Error::InvalidIndex)?;
                symbol.facets[0].ancillary.extend([
                    (EvidenceKind::Example, span),
                    (EvidenceKind::ExampleInfo, info),
                ]);
            }
        }
        for link in &doc.links {
            let range = checked!(file, &link.span)?;
            let destination = checked!(file, &link.destination)?;
            let owner = capture.owner(link.section)?.map(|p| p.id.clone());
            let target = unresolved(Unresolved::LiteralLink, file.raw(destination));
            let (mut edge, key) =
                file.edge(owner, range, EdgeKind::MarkdownLink, target, &provenance);
            edge.ancillary
                .push((EvidenceKind::LinkDestination, destination));
            if let Some(definition) = &link.definition {
                edge.ancillary
                    .push((EvidenceKind::LinkDefinition, checked!(file, definition)?));
            }
            capture.edges.push((edge, key));
        }
        self.append(capture);
        Ok(())
    }

    pub fn add_python(
        &mut self,
        file: &SourceFile<'_>,
        doc: &python::PythonModule,
    ) -> Result<(), Error> {
        let mut capture = Self::default();
        let provenance = Provenance::Python;
        for span in [&doc.span, &doc.docstring]
            .into_iter()
            .flatten()
            .chain(doc.issues.iter().filter_map(|i| i.span.as_ref()))
        {
            checked!(file, span)?;
        }
        for definition in &doc.definitions {
            let range = checked!(file, &definition.span)?;
            let mut facet = Facet::new(provenance.clone());
            let signature = checked!(file, &definition.signature)?;
            facet.ancillary.push((EvidenceKind::Signature, signature));
            facet.signature = Some(file.raw(signature).into());
            facet.incomplete = definition.incomplete;
            for decorator in &definition.decorators {
                facet
                    .ancillary
                    .push((EvidenceKind::Decorator, checked!(file, decorator)?));
            }
            if let Some(docstring) = &definition.docstring {
                facet
                    .documentation
                    .push(file.documentation(checked!(file, docstring)?));
            }
            let kind = match definition.kind {
                python::DefinitionKind::Class => Kind::PythonClass,
                python::DefinitionKind::Function => Kind::PythonFunction,
                python::DefinitionKind::Method => Kind::PythonMethod,
            };
            let mut key = file.key("python");
            key.push(definition.qualified_name.clone());
            let candidate = file.candidate(kind, range, definition.name.clone(), key, facet);
            capture.parent(file, &candidate, definition.parent, &provenance)?;
            capture.symbols.push(candidate);
        }
        let import_target = |import: &python::Import| {
            (
                Endpoint::Import {
                    level: import.level,
                    module: import.module.clone(),
                    name: import.name.clone(),
                    alias: import.alias.clone(),
                },
                None,
            )
        };
        for import in &doc.imports {
            let owner = capture.owner(import.owner)?.map(|p| p.id.clone());
            let range = checked!(file, &import.span)?;
            capture.edges.push(file.edge(
                owner,
                range,
                EdgeKind::ImportBinding,
                import_target(import),
                &provenance,
            ));
        }
        for reference in &doc.references {
            use python::Resolution::*;
            let owner = capture.owner(reference.owner)?.map(|p| p.id.clone());
            let range = checked!(file, &reference.span)?;
            let raw = file.raw(range);
            let (kind, target) = match reference.resolution {
                Definition(i) => (
                    EdgeKind::Reference,
                    binding(
                        capture
                            .symbols
                            .get(i)
                            .ok_or(Error::InvalidIndex)?
                            .key
                            .clone(),
                        raw,
                        Unresolved::Unindexed,
                    ),
                ),
                Import(i) => (
                    EdgeKind::ImportBinding,
                    import_target(doc.imports.get(i).ok_or(Error::InvalidIndex)?),
                ),
                Ambiguous => (EdgeKind::Unresolved, unresolved(Unresolved::Ambiguous, raw)),
                Dynamic => (EdgeKind::Unresolved, unresolved(Unresolved::Dynamic, raw)),
            };
            capture
                .edges
                .push(file.edge(owner, range, kind, target, &provenance));
        }
        self.append(capture);
        Ok(())
    }

    pub fn finish(self) -> Inventory {
        let mut symbols = self.symbols;
        symbols.sort();
        let mut keys: BTreeMap<Key, Vec<usize>> = BTreeMap::new();
        for (i, candidate) in symbols.iter().enumerate() {
            keys.entry(candidate.key.clone()).or_default().push(i);
        }
        for group in keys.values().filter(|g| g.len() > 1) {
            for &i in group {
                symbols[i].ambiguous = true;
            }
        }
        let mut edges = Vec::new();
        for (mut edge, key) in self.edges {
            if let Some(group) = key.as_ref().and_then(|key| keys.get(key)) {
                let symbol = &symbols[group[0]];
                if symbol.ambiguous {
                    if let Endpoint::Unresolved { reason, .. } = &mut edge.endpoint {
                        *reason = Unresolved::Ambiguous;
                    }
                } else if symbol
                    .facets
                    .iter()
                    .any(|f| f.provenance == edge.provenance && !f.incomplete)
                {
                    edge.endpoint = Endpoint::Symbol(symbol.id.clone());
                }
            }
            edges.push(edge);
        }
        edges.sort();
        Inventory { symbols, edges }
    }
}

impl Inventory {
    pub fn review(&self, mapping: &ReviewedMapping) -> ReviewStatus {
        if mapping.scheme != SCHEME {
            return ReviewStatus::OutdatedScheme;
        }
        let id = &mapping.target.0;
        if id.len() != 64
            || !id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return ReviewStatus::InvalidTarget;
        }
        let mut matched = self.symbols.iter().filter(|s| s.id == mapping.target);
        match matched.next() {
            Some(symbol) if symbol.ambiguous || matched.next().is_some() => ReviewStatus::Ambiguous,
            Some(symbol) if symbol.facets.iter().any(|f| !f.incomplete) => ReviewStatus::Current,
            _ => ReviewStatus::Unindexed,
        }
    }
}

#[cfg(test)]
mod tests;
