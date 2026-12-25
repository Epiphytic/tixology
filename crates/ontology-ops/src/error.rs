//! Structured error types for `tixology-ontology-ops`.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OntologyOpsError {
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

impl OntologyOpsError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            details: None,
        }
    }

    pub fn with_details(
        code: impl Into<String>,
        message: impl Into<String>,
        details: Value,
    ) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            details: Some(details),
        }
    }

    pub fn source_not_found(message: impl Into<String>) -> Self {
        Self::new("source_not_found", message)
    }

    pub fn exit_code(&self) -> u8 {
        match self.code.as_str() {
            "busy" | "source_not_found" | "conflict" | "rework_required" => 1,
            "io_error" | "subprocess_failed" => 1,
            _ => 2,
        }
    }
}

impl fmt::Display for OntologyOpsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for OntologyOpsError {}

impl From<std::io::Error> for OntologyOpsError {
    fn from(err: std::io::Error) -> Self {
        Self::new("io_error", format!("I/O failure ({})", err.kind()))
    }
}

impl From<serde_json::Error> for OntologyOpsError {
    fn from(_: serde_json::Error) -> Self {
        Self::new("invalid_json", "JSON parsing or serialization failed")
    }
}

pub type OntologyResult<T> = Result<T, OntologyOpsError>;
