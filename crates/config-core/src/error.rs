//! Structured diagnostics and error types shared across native CLI and WASM.

use std::fmt;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    Error,
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ConfigDiagnostic {
    pub code: String,
    pub path: String,
    pub severity: DiagnosticSeverity,
    pub message: String,
}

impl ConfigDiagnostic {
    pub fn error(
        code: impl Into<String>,
        path: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            path: path.into(),
            severity: DiagnosticSeverity::Error,
            message: message.into(),
        }
    }

    pub fn warning(
        code: impl Into<String>,
        path: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            path: path.into(),
            severity: DiagnosticSeverity::Warning,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigError {
    pub code: String,
    pub message: String,
    #[serde(default)]
    pub diagnostics: Vec<ConfigDiagnostic>,
}

impl ConfigError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            diagnostics: Vec::new(),
        }
    }

    pub fn with_diagnostics(
        code: impl Into<String>,
        message: impl Into<String>,
        mut diagnostics: Vec<ConfigDiagnostic>,
    ) -> Self {
        diagnostics.sort();
        Self {
            code: code.into(),
            message: message.into(),
            diagnostics,
        }
    }

    pub fn is_validation_or_input(&self) -> bool {
        self.code != "io_error"
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)?;
        if !self.diagnostics.is_empty() {
            let error_count = self
                .diagnostics
                .iter()
                .filter(|d| d.severity == DiagnosticSeverity::Error)
                .count();
            write!(f, " ({error_count} error(s))")?;
        }
        Ok(())
    }
}

impl std::error::Error for ConfigError {}

/// Formats a `serde_json::Error` without echoing offending raw input values.
pub fn sanitize_serde_error(err: &serde_json::Error) -> String {
    let msg = err.to_string();
    if let Some(rest) = msg.strip_prefix("missing field ") {
        return format!("missing required field {rest}");
    }
    if let Some(rest) = msg.strip_prefix("duplicate field ") {
        return format!("duplicate field {rest}");
    }
    if msg.starts_with("unknown field ") {
        if let Some(idx) = msg.rfind(", expected ") {
            return format!("unknown field (expected {})", &msg[idx + 11..]);
        }
        return "unknown field".to_owned();
    }
    if msg.starts_with("unknown variant ") {
        if let Some(idx) = msg.rfind(", expected ") {
            return format!("unknown variant (expected {})", &msg[idx + 11..]);
        }
        return "unknown variant".to_owned();
    }
    if msg.starts_with("invalid type:") {
        if let Some(idx) = msg.rfind(", expected ") {
            return format!("invalid value type (expected {})", &msg[idx + 11..]);
        }
        return "invalid value type".to_owned();
    }
    if msg.starts_with("invalid value:") {
        if let Some(idx) = msg.rfind(", expected ") {
            return format!("invalid value (expected {})", &msg[idx + 11..]);
        }
        return "invalid value".to_owned();
    }
    if msg.starts_with("invalid length ") {
        if let Some(idx) = msg.rfind(", expected ") {
            return format!("invalid length (expected {})", &msg[idx + 11..]);
        }
        return "invalid length".to_owned();
    }
    "configuration does not match expected schema".to_owned()
}
