use std::fmt;

use serde::{Deserialize, Serialize};

/// Default maximum signed request envelope size, including JSON encoding.
pub const MAX_BODY_BYTES: usize = 64 * 1024;

/// Maximum expanded bytes for a single RDF graph.
pub const MAX_RDF_GRAPH_BYTES: usize = 256 * 1024;

/// Space for an expanded graph, JSON escaping, and envelope metadata.
pub const MAX_RDF_BODY_BYTES: usize = 2 * MAX_RDF_GRAPH_BYTES + 16 * 1024;

/// Only these HTTP routes can carry an envelope above the default limit.
#[derive(Clone, Copy)]
pub enum RdfRequest {
    Import,
    Proposal,
}

impl RdfRequest {
    pub fn for_route(method: &str, route: &str) -> Option<Self> {
        match (method, route.split('?').next().unwrap_or_default()) {
            ("POST", "/imports") => Some(Self::Import),
            ("POST", "/proposals") => Some(Self::Proposal),
            _ => None,
        }
    }

    pub fn for_large_body(method: &str, route: &str, body: &[u8]) -> Option<Self> {
        Self::for_route(method, route).filter(|_| {
            body.len() <= MAX_RDF_BODY_BYTES
                && body
                    .iter()
                    .copied()
                    .find(|byte| !byte.is_ascii_whitespace())
                    == Some(b'{')
        })
    }

    pub fn body_limit(method: &str, route: &str) -> usize {
        Self::for_route(method, route).map_or(MAX_BODY_BYTES, |_| MAX_RDF_BODY_BYTES)
    }
}

/// Discriminators for oversized RDF envelopes. Full validation belongs to the handlers.
#[derive(Deserialize)]
pub struct RdfEnvelope {
    format: Option<String>,
    kind: Option<String>,
}

impl RdfEnvelope {
    pub fn matches(&self, request: RdfRequest) -> bool {
        match request {
            RdfRequest::Import => self.format.as_deref() == Some("turtle"),
            RdfRequest::Proposal => self.kind.as_deref() == Some("ontology_edit"),
        }
    }
}

/// Initial project schema. Hosts enforce foreign keys on each connection and apply this
/// in the transaction that records version 1 (native user_version or Worker schema table).
pub const MIGRATION_V1: &str = include_str!("../migrations/0001_initial.sql");

/// The request and response body for the phase 1 node endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Node {
    pub id: String,
    pub path: String,
    pub title: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationError {
    Id,
    Path,
    Title,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Id => "id must contain 1 to 128 ASCII letters, digits, hyphens, or underscores",
            Self::Path => "path must be a canonical /task/, /spec/, or /history/ path of at most 1024 bytes",
            Self::Title => "title must contain non-whitespace text, without control characters, in at most 512 UTF-8 bytes",
        })
    }
}

impl std::error::Error for ValidationError {}

/// ID values are safe to use as a single HTTP path segment.
pub fn validate_id(id: &str) -> Result<(), ValidationError> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(ValidationError::Id);
    }
    Ok(())
}

/// Check that a path is canonical in the task, spec, or history tree.
pub fn validate_path(path: &str) -> Result<(), ValidationError> {
    let segments = path
        .strip_prefix('/')
        .and_then(|path| path.strip_suffix('/'))
        .ok_or(ValidationError::Path)?;
    let mut segments = segments.split('/');
    if path.len() > 1024
        || !matches!(segments.next(), Some("task" | "spec" | "history"))
        || !segments.all(|segment| {
            !segment.is_empty()
                && segment.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'-' | b'_')
                })
        })
    {
        return Err(ValidationError::Path);
    }

    Ok(())
}

impl Node {
    /// Validate the fields without normalizing them.
    ///
    /// A path has leading and trailing slashes and starts with the tree name
    /// `task`, `spec`, or `history`. Each additional segment contains at least
    /// one lowercase ASCII letter, digit, hyphen, or underscore. Tree roots
    /// are valid paths. The path limit is 1024 bytes.
    ///
    /// A title can use Unicode and whitespace, with a 512-byte UTF-8 limit,
    /// and must contain non-whitespace text and no control characters.
    pub fn validate(&self) -> Result<(), ValidationError> {
        validate_id(&self.id)?;

        validate_path(&self.path)?;

        if self.title.len() > 512
            || self.title.trim().is_empty()
            || self.title.chars().any(char::is_control)
        {
            return Err(ValidationError::Title);
        }
        Ok(())
    }
}

/// Classify requests before checking credentials that are limited to reads.
pub fn is_read_only(method: &str, route: &str) -> bool {
    let route = route.split('?').next().unwrap_or_default();
    method == "GET"
        || (method == "POST"
            && matches!(
                route,
                "/exports/jsonld"
                    | "/exports/yaml"
                    | "/exports/turtle"
                    | "/search"
                    | "/history/query"
            ))
}
