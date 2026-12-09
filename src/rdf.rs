//! Deterministic Turtle to N-Triples transport encoding for RDF publication v1.
//!
//! Emission order and blank labels belong to one document. A storage consumer
//! must qualify a label with its source revision before comparing it to a label
//! from a different document. Statement bytes and source hashes are transport
//! data. Semantic equality requires a separate RDF graph comparison.

use std::{
    collections::{HashMap, hash_map::Entry},
    fmt::{self, Write as _},
    io::{self, Read},
};

use oxrdf::{BlankNode, LiteralRef, NamedNodeRef, NamedOrBlankNode, Term, Triple, vocab::xsd};
use oxttl::{TurtleParser, TurtleSyntaxError, turtle::SliceTurtleParser};
use sha2::{Digest, Sha256};

pub mod packing;

/// Work limits for the complete document, including duplicate statements.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub statements: usize,
    pub bytes: usize,
    pub blank_nodes: usize,
}

#[derive(Debug)]
pub enum Error {
    InvalidBase,
    Turtle(TurtleSyntaxError),
    StatementLimit { limit: usize },
    BlankNodeLimit { limit: usize },
    ByteLimit { limit: usize, statement: usize },
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBase => formatter.write_str("Turtle base must be an absolute IRI"),
            Self::Turtle(error) => write!(formatter, "invalid Turtle: {error}"),
            Self::StatementLimit { limit } => {
                write!(
                    formatter,
                    "Turtle document exceeds {limit} emitted statements"
                )
            }
            Self::BlankNodeLimit { limit } => {
                write!(
                    formatter,
                    "Turtle document exceeds {limit} distinct blank nodes"
                )
            }
            Self::ByteLimit { limit, statement } => write!(
                formatter,
                "Turtle document exceeds {limit} encoded bytes at emitted statement {statement}"
            ),
        }
    }
}

impl std::error::Error for Error {}

/// One parser and label namespace per source document.
///
/// Consume through EOF to validate the complete input. The caller can bound
/// raw input separately from the expanded statement and byte budgets.
/// The first error terminates the stream.
pub struct TurtleV1<'a> {
    parser: SliceTurtleParser<'a>,
    labels: HashMap<BlankNode, usize>,
    limits: Limits,
    statements: usize,
    bytes: usize,
    finished: bool,
}

impl<'a> TurtleV1<'a> {
    pub fn new(input: &'a str, base: Option<&str>, limits: Limits) -> Result<Self, Error> {
        let mut parser = TurtleParser::new();
        if let Some(base) = base {
            parser = parser.with_base_iri(base).map_err(|_| Error::InvalidBase)?;
        }
        Ok(Self {
            parser: parser.for_slice(input.as_bytes()),
            labels: HashMap::new(),
            limits,
            statements: 0,
            bytes: 0,
            finished: false,
        })
    }

    fn encode(&mut self, triple: Triple) -> Result<String, Error> {
        if self.statements == self.limits.statements {
            return Err(Error::StatementLimit {
                limit: self.limits.statements,
            });
        }
        let line = encode_v1_statement(&triple, |line, node| self.push_blank(line, node.clone()))?;

        if line.len() > self.limits.bytes - self.bytes {
            return Err(Error::ByteLimit {
                limit: self.limits.bytes,
                statement: self.statements + 1,
            });
        }
        self.bytes += line.len();
        self.statements += 1;
        Ok(line)
    }

    fn push_blank(&mut self, line: &mut String, node: BlankNode) -> Result<(), Error> {
        let next = self.labels.len();
        let label = match self.labels.entry(node) {
            Entry::Occupied(entry) => *entry.get(),
            Entry::Vacant(entry) if next < self.limits.blank_nodes => *entry.insert(next),
            Entry::Vacant(_) => {
                return Err(Error::BlankNodeLimit {
                    limit: self.limits.blank_nodes,
                });
            }
        };
        write!(line, "_:b{label}").unwrap();
        Ok(())
    }
}

impl Iterator for TurtleV1<'_> {
    type Item = Result<String, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.finished {
            return None;
        }
        let Some(triple) = self.parser.next() else {
            self.finished = true;
            return None;
        };
        let result = triple
            .map_err(Error::Turtle)
            .and_then(|triple| self.encode(triple));
        self.finished = result.is_err();
        Some(result)
    }
}

/// Encode one parsed statement with the caller's document-wide blank labels.
pub fn encode_v1_statement<E>(
    triple: &Triple,
    mut blank: impl FnMut(&mut String, &BlankNode) -> Result<(), E>,
) -> Result<String, E> {
    let mut line = String::new();
    match &triple.subject {
        NamedOrBlankNode::NamedNode(iri) => push_iri(&mut line, iri.as_ref()),
        NamedOrBlankNode::BlankNode(node) => blank(&mut line, node)?,
    }
    line.push(' ');
    push_iri(&mut line, triple.predicate.as_ref());
    line.push(' ');
    match &triple.object {
        Term::NamedNode(iri) => push_iri(&mut line, iri.as_ref()),
        Term::BlankNode(node) => blank(&mut line, node)?,
        Term::Literal(literal) => push_literal(&mut line, literal.as_ref()),
    }
    line.push_str(" .\n");

    Ok(line)
}

/// Hash the original source bytes, before parsing or resolving a base.
pub fn raw_sha256(mut input: impl Read) -> io::Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    io::copy(&mut input, &mut hasher)?;
    Ok(hasher.finalize().into())
}

fn push_iri(line: &mut String, iri: NamedNodeRef<'_>) {
    // The validated parser has decoded Turtle escapes and resolved relative IRIs.
    line.push('<');
    line.push_str(iri.as_str());
    line.push('>');
}

fn push_literal(line: &mut String, literal: LiteralRef<'_>) {
    line.push('"');
    for ch in literal.value().chars() {
        match ch {
            '\t' => line.push_str("\\t"),
            '\n' => line.push_str("\\n"),
            '\r' => line.push_str("\\r"),
            '\u{8}' => line.push_str("\\b"),
            '\u{c}' => line.push_str("\\f"),
            '"' => line.push_str("\\\""),
            '\\' => line.push_str("\\\\"),
            '\u{0}'..='\u{1f}' | '\u{7f}'..='\u{9f}' | '\u{fffe}' | '\u{ffff}' => {
                write!(line, "\\u{:04X}", u32::from(ch)).unwrap();
            }
            _ => line.push(ch),
        }
    }
    line.push('"');
    if let Some(language) = literal.language() {
        // oxrdf normalizes RDF 1.1 language tags to ASCII lowercase.
        line.push('@');
        line.push_str(language);
    } else if literal.datatype() != xsd::STRING {
        line.push_str("^^");
        push_iri(line, literal.datatype());
    }
}
