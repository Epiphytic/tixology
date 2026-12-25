pub mod role_preflight;
use std::fmt;

use serde::{Deserialize, Serialize};

pub mod execution_capabilities;
#[cfg(feature = "rdf")]
pub mod rdf;
pub mod redaction;
pub mod stale;
pub mod ticket_lint;

/// Maximum signed request envelope size, including JSON encoding.
pub const MAX_BODY_BYTES: usize = 64 * 1024;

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

/// Exact query suffix for including the latest command execution in task status.
pub const TASK_STATUS_LATEST_COMMAND_QUERY: &str = "?include=latest-command";

/// Match the signed linked intake route without broadening authorization to
/// neighboring task operations.
pub fn is_rdf_linked_intake_route(route: &str) -> bool {
    route
        .strip_prefix("/tasks/")
        .and_then(|task| task.split_once('/'))
        .is_some_and(|(id, rest)| rest == "intake/linked" && validate_id(id).is_ok())
}

/// Identify RDF queries that can write private continuation metadata.
pub fn is_rdf_cursor_query(route: &str) -> bool {
    is_rdf_linked_intake_route(route)
        || matches!(
            route,
            "/imports/rdf-neighborhood"
                | "/imports/rdf-retrieval/find"
                | "/imports/rdf-retrieval/follow"
                | "/imports/rdf-retrieval/explain"
        )
}

/// Match the exact opt-in query for a signed foreground detail read.
pub fn is_foreground_node_detail(method: &str, route: &str) -> bool {
    method == "GET"
        && route
            .strip_prefix("/nodes/")
            .and_then(|suffix| suffix.strip_suffix("?access=foreground"))
            .is_some_and(|id| !id.is_empty() && !id.contains(['/', '?']))
}

/// Classify requests before checking credentials that are limited to reads.
pub fn is_read_only(method: &str, route: &str) -> bool {
    let path = route.split('?').next().unwrap_or_default();
    method == "GET"
        || (method == "POST"
            && (route == "/imports/rdf-mirror/status"
                || route == "/imports/validate"
                || matches!(route, "/graph/check" | "/graph/dependencies")
                || matches!(route, "/tasks/add/preview" | "/secrets/authoring-preview")
                || matches!(
                    route,
                    "/memory-eligibility" | "/eligibility-policy/validate"
                )
                || matches!(route, "/tasks/list" | "/tasks/duplicates")
                || matches!(
                    route,
                    "/dashboard/status" | "/dashboard/task" | "/dashboard/phase"
                )
                || route == "/workflow/stale"
                || route == "/schemas/read"
                || route == "/schemas/effective"
                || route == "/schemas/history"
                || matches!(
                    route,
                    "/registry/read"
                        | "/registry/receipt"
                        | "/registry/payload"
                        | "/registry/discover"
                        | "/registry/mirror/read"
                        | "/registry/mirror/export"
                        | "/registry/mirror/receipt"
                        | "/registry/mirror/checkpoint/export"
                        | "/registry/mirror/checkpoint/status"
                )
                || is_rdf_cursor_query(path)
                || matches!(
                    path,
                    "/exports/jsonld"
                        | "/exports/yaml"
                        | "/exports/turtle"
                        | "/search"
                        | "/history/query"
                        | "/imports/rdf-mirror/pending"
                        | "/imports/rdf-stage/read"
                        | "/imports/rdf-stage/checksum"
                        | "/imports/rdf-stage/checksum/part"
                        | "/imports/rdf-stage/version"
                )))
}

#[test]
fn schema_validation_is_an_exact_read_route() {
    assert!(is_read_only("POST", "/imports/validate"));
    assert!(!is_rdf_cursor_query("/imports/validate"));
    for route in [
        "/imports",
        "/imports/validate?q=1",
        "/imports/validate/other",
    ] {
        assert!(!is_read_only("POST", route));
    }
}

#[test]
fn graph_dependencies_is_an_exact_read_route() {
    assert!(is_read_only("POST", "/graph/dependencies"));
    for route in [
        "/graph/dependencies?task=example",
        "/graph/dependencies/other",
    ] {
        assert!(!is_read_only("POST", route));
    }
    assert!(!is_read_only("PATCH", "/graph/dependencies"));
}

#[test]
fn memory_eligibility_is_an_exact_read_route() {
    assert!(is_read_only("POST", "/memory-eligibility"));
    assert!(!is_read_only("POST", "/memory-eligibility?override=1"));
    assert!(!is_read_only("POST", "/memory-eligibility/other"));
}

#[test]
fn dashboard_status_routes_are_exact_read_only_routes() {
    for route in ["/dashboard/status", "/dashboard/task", "/dashboard/phase"] {
        assert!(is_read_only("POST", route), "{route}");
        assert!(
            !is_read_only("POST", &format!("{route}?extra=1")),
            "{route}"
        );
        assert!(!is_read_only("POST", &format!("{route}/extra")), "{route}");
    }
    assert!(!is_read_only("POST", "/dashboard/invitations/issue"));
}

/// Public diagnostics for scoped secret delivery.
pub mod secret_authorization {
    pub const WORKER_INELIGIBLE: &str = "WORKER_INELIGIBLE";
    pub const WORKER_INELIGIBLE_MESSAGE: &str =
        "Secret delivery denied. This model or host is not eligible for this task.";
}
