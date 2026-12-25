//! Structured error types for `tixology-pool-ops`.

use std::fmt;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolOpsError {
    pub code: String,
    pub message: String,
}

impl PoolOpsError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn exit_code(&self) -> u8 {
        match self.code.as_str() {
            "busy" | "blocked" | "io_error" | "sqlite_error" | "subprocess_failed" => 1,
            _ => 2,
        }
    }
}

impl fmt::Display for PoolOpsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for PoolOpsError {}

impl From<std::io::Error> for PoolOpsError {
    fn from(err: std::io::Error) -> Self {
        Self::new("io_error", format!("I/O failure ({})", err.kind()))
    }
}

impl From<serde_json::Error> for PoolOpsError {
    fn from(_: serde_json::Error) -> Self {
        Self::new("invalid_json", "JSON parsing or serialization failed")
    }
}

impl From<rusqlite::Error> for PoolOpsError {
    fn from(_: rusqlite::Error) -> Self {
        Self::new("sqlite_error", "SQLite operation failed")
    }
}

impl From<tixology_turn_policy::TurnPolicyError> for PoolOpsError {
    fn from(err: tixology_turn_policy::TurnPolicyError) -> Self {
        Self::new(err.code, err.message)
    }
}

pub type PoolResult<T> = Result<T, PoolOpsError>;
