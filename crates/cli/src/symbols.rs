//! Join extractor evidence with versioned symbol identities.
//!
//! Identities depend on semantic keys and relative paths. A kind, path, or
//! Markdown ancestor change gives a new ID. Reviewed contracts stay separate
//! from extracted documentation. A missing ID means unindexed.

use crate::{
    markdown, python, rust_source,
    source_range::{SourceRange, SourceRangeError, SourceText},
};
use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use sha2::{Digest, Sha256};

pub const SCHEME: &str = "tix-symbol-v1";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Id(pub String);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Kind {
    Rust(i32),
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
    Rust {
        manifest: String,
        target: Option<String>,
        features: Vec<String>,
        no_default_features: bool,
    },
    Python,
    Markdown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum EvidenceKind {
    Enclosing,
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
    External,
    Unindexed,
    MissingSymbol,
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

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct LocalOccurrence {
    pub path: String,
    pub symbol: String,
    pub range: Span,
    pub enclosing: Option<Span>,
    pub roles: i32,
    pub provenance: Provenance,
}

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct Inventory {
    pub symbols: Vec<Symbol>,
    pub edges: Vec<Edge>,
    pub rust_locals: Vec<LocalOccurrence>,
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
    PathMismatch,
    MissingSource,
    InvalidUtf8,
    InvalidSpan(SourceRangeError),
    CoordinateMismatch,
    InvalidIndex,
    InvalidScipSymbol,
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
            Kind::Rust(kind) => format!("scip:{kind}"),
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
    locals: Vec<LocalOccurrence>,
}

impl Builder {
    fn append(&mut self, capture: Self) {
        self.symbols.extend(capture.symbols);
        self.edges.extend(capture.edges);
        self.locals.extend(capture.locals);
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

    pub fn add_rust(
        &mut self,
        file: &SourceFile<'_>,
        index: &rust_source::RustIndex,
    ) -> Result<(), Error> {
        use rust_source::Role;
        let doc = index
            .documents
            .iter()
            .find(|doc| doc.path == file.path)
            .ok_or(Error::PathMismatch)?;
        let mut capture = Self::default();
        let profile = &index.profile;
        let mut features = profile.features.clone();
        features.sort();
        features.dedup();
        let provenance = Provenance::Rust {
            manifest: profile.manifest.clone(),
            target: profile.target.clone(),
            features,
            no_default_features: profile.no_default_features,
        };
        let mut symbols = BTreeMap::new();
        for symbol in &doc.symbols {
            // Duplicate metadata cannot select a source of documentation or kind.
            symbols
                .entry(&symbol.id)
                .and_modify(|entry| *entry = None)
                .or_insert(Some(symbol));
        }
        let external: BTreeSet<_> = index
            .external_symbols
            .iter()
            .map(|s| s.id.as_str())
            .collect();
        for occurrence in &doc.occurrences {
            let range = checked!(file, &occurrence.span)?;
            let enclosing = occurrence
                .enclosing
                .as_ref()
                .map(|s| checked!(file, s))
                .transpose()?;
            let name = &occurrence.symbol;
            if let Some(local) = name.strip_prefix("local ") {
                if local.is_empty() || !local.bytes().all(simple) {
                    return Err(Error::InvalidScipSymbol);
                }
                capture.locals.push(LocalOccurrence {
                    path: file.path.into(),
                    symbol: name.clone(),
                    range,
                    enclosing,
                    roles: occurrence.roles,
                    provenance: provenance.clone(),
                });
                continue;
            }
            let key = if name.is_empty() || occurrence.role == Role::Unresolved {
                None
            } else {
                Some(scip_key(name)?)
            };
            if let Some(key) = key.as_ref()
                && occurrence.role == Role::Definition
            {
                let info = symbols.get(name).copied().flatten();
                let mut facet = Facet::new(provenance.clone());
                if let Some(info) = info {
                    facet.documentation = info
                        .documentation
                        .iter()
                        .map(|text| Documentation {
                            text: text.clone(),
                            span: None,
                        })
                        .collect();
                    facet.signature = info.signature.clone();
                }
                facet
                    .ancillary
                    .extend(enclosing.map(|span| (EvidenceKind::Enclosing, span)));
                let kind = Kind::Rust(info.map_or(0, |info| info.kind));
                let label = info.map_or(file.raw(range), |info| info.display_name.as_str());
                let mut candidate = file.candidate(kind, range, label.into(), key.clone(), facet);
                candidate.ambiguous = symbols.get(name).is_some_and(Option::is_none);
                capture.symbols.push(candidate);
                if occurrence.roles & 2 == 0 {
                    continue;
                }
            }
            let (kind, target) = match key {
                Some(key) => {
                    let kind = if occurrence.roles & 2 != 0 {
                        EdgeKind::ImportBinding
                    } else {
                        EdgeKind::Reference
                    };
                    let reason = if external.contains(name.as_str()) {
                        Unresolved::External
                    } else {
                        Unresolved::Unindexed
                    };
                    (kind, binding(key, name, reason))
                }
                None => (
                    EdgeKind::Unresolved,
                    unresolved(Unresolved::MissingSymbol, name),
                ),
            };
            let (mut edge, key) = file.edge(None, range, kind, target, &provenance);
            edge.ancillary
                .extend(enclosing.map(|span| (EvidenceKind::Enclosing, span)));
            capture.edges.push((edge, key));
        }
        self.append(capture);
        Ok(())
    }

    pub fn finish(mut self) -> Inventory {
        self.symbols.sort();
        let mut combined: Vec<Symbol> = Vec::new();
        for mut symbol in self.symbols {
            if let Some(last) = combined.last_mut()
                && matches!(symbol.kind, Kind::Rust(_))
                && last.id == symbol.id
                && last.range == symbol.range
                && last
                    .facets
                    .iter()
                    .all(|f| f.provenance != symbol.facets[0].provenance)
            {
                last.facets.append(&mut symbol.facets);
                last.ambiguous |= symbol.ambiguous;
            } else {
                combined.push(symbol);
            }
        }
        let mut keys: BTreeMap<Key, Vec<usize>> = BTreeMap::new();
        for (i, candidate) in combined.iter().enumerate() {
            keys.entry(candidate.key.clone()).or_default().push(i);
        }
        for group in keys.values().filter(|g| g.len() > 1) {
            for &i in group {
                combined[i].ambiguous = true;
            }
        }
        let mut edges = Vec::new();
        for (mut edge, key) in self.edges {
            if let Some(group) = key.as_ref().and_then(|key| keys.get(key)) {
                let symbol = &combined[group[0]];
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
        self.locals.sort();
        Inventory {
            symbols: combined,
            edges,
            rust_locals: self.locals,
        }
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

// SCIP strings have four space-separated fields, with doubled spaces within
// fields. Descriptor names can use backticks with doubled backticks inside.
fn scip_key(input: &str) -> Result<Key, Error> {
    fn field(input: &str) -> Option<(&str, &str)> {
        let mut bytes = input.bytes().enumerate().peekable();
        while let Some((i, byte)) = bytes.next() {
            if byte.is_ascii_control() {
                return None;
            }
            if byte == b' ' {
                if bytes.next_if(|&(_, next)| next == b' ').is_none() {
                    return (i != 0).then(|| (&input[..i], &input[i + 1..]));
                }
            }
        }
        None
    }
    let invalid = Error::InvalidScipSymbol;
    let (scheme, rest) = field(input).ok_or(Error::InvalidScipSymbol)?;
    let (manager, rest) = field(rest).ok_or(Error::InvalidScipSymbol)?;
    let (package, rest) = field(rest).ok_or(Error::InvalidScipSymbol)?;
    let (_, descriptors) = field(rest).ok_or(Error::InvalidScipSymbol)?;
    if scheme.starts_with("local") || !valid_descriptors(descriptors) {
        return Err(invalid);
    }
    Ok(vec![
        "rust".into(),
        scheme.into(),
        manager.into(),
        package.into(),
        descriptors.into(),
    ])
}

fn simple(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'-' | b'$')
}

fn identifier(rest: &str) -> Option<&str> {
    if let Some(escaped) = rest.strip_prefix('\x60') {
        let mut ticks = escaped.match_indices('\x60').peekable();
        while let Some((i, _)) = ticks.next() {
            if ticks.next_if(|&(next, _)| next == i + 1).is_none() {
                return (i > 0 && !escaped[..i].bytes().all(simple)).then(|| &escaped[i + 1..]);
            }
        }
        None
    } else {
        let n = rest.bytes().take_while(|&b| simple(b)).count();
        (n != 0).then(|| &rest[n..])
    }
}

fn valid_descriptors(mut rest: &str) -> bool {
    if rest.is_empty() {
        return false;
    }
    while !rest.is_empty() {
        let next = if let Some(name) = rest.strip_prefix('[') {
            identifier(name).and_then(|tail| tail.strip_prefix(']'))
        } else if let Some(name) = rest.strip_prefix('(') {
            identifier(name).and_then(|tail| tail.strip_prefix(')'))
        } else {
            identifier(rest).and_then(|tail| {
                if let Some(disambiguator) = tail.strip_prefix('(') {
                    let n = disambiguator.bytes().take_while(|&b| simple(b)).count();
                    disambiguator[n..].strip_prefix(").")
                } else {
                    tail.strip_prefix(['/', '#', '.', ':', '!'])
                }
            })
        };
        let Some(next) = next else { return false };
        rest = next;
    }
    true
}

#[cfg(test)]
mod tests;
