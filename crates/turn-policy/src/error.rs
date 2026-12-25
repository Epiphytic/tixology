//! Structured error type shared across native CLI, turn runtime, and WASM.

use std::fmt;

use serde::{Deserialize, Serialize};
use tixology_config_core::ConfigError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnPolicyError {
    pub code: String,
    pub message: String,
}

impl TurnPolicyError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for TurnPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for TurnPolicyError {}

impl From<ConfigError> for TurnPolicyError {
    fn from(err: ConfigError) -> Self {
        Self {
            code: err.code,
            message: err.message,
        }
    }
}
