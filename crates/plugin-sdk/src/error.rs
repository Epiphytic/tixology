//! Structured plugin error types shared across native CLI, plugins, and WASM.

use std::fmt;

use serde::{Deserialize, Serialize};
use tixology_config_core::{ConfigDiagnostic, ConfigError, DiagnosticSeverity};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginErrorKind {
    InvalidManifest,
    InvalidConfig,
    PermissionDenied,
    MissingSecretRef,
    StaleRevision,
    PreflightFailed,
    Disconnected,
    Timeout,
    DuplicateDelivery,
    Lifecycle,
    NotFound,
    PayloadTooLarge,
    Io,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginError {
    pub code: String,
    pub kind: PluginErrorKind,
    pub retryable: bool,
    pub message: String,
    #[serde(default)]
    pub diagnostics: Vec<ConfigDiagnostic>,
}

impl PluginError {
    pub fn new(kind: PluginErrorKind, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            kind,
            retryable: false,
            message: message.into(),
            diagnostics: Vec::new(),
        }
    }

    pub fn retryable(
        kind: PluginErrorKind,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            kind,
            retryable: true,
            message: message.into(),
            diagnostics: Vec::new(),
        }
    }

    pub fn with_diagnostics(
        kind: PluginErrorKind,
        code: impl Into<String>,
        message: impl Into<String>,
        mut diagnostics: Vec<ConfigDiagnostic>,
    ) -> Self {
        diagnostics.sort();
        Self {
            code: code.into(),
            kind,
            retryable: false,
            message: message.into(),
            diagnostics,
        }
    }

    pub fn is_validation_or_input(&self) -> bool {
        !matches!(self.kind, PluginErrorKind::Io)
    }
}

impl fmt::Display for PluginError {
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

impl std::error::Error for PluginError {}

impl From<ConfigError> for PluginError {
    fn from(err: ConfigError) -> Self {
        let kind = match err.code.as_str() {
            "io_error" | "unsafe_symlink" | "invalid_file_type" | "unsafe_owner"
            | "unsafe_permissions" | "file_too_large" | "invalid_utf8" | "invalid_path" => {
                PluginErrorKind::Io
            }
            "not_found" => PluginErrorKind::NotFound,
            "payload_too_large" => PluginErrorKind::PayloadTooLarge,
            _ => PluginErrorKind::InvalidConfig,
        };
        Self::with_diagnostics(kind, err.code, err.message, err.diagnostics)
    }
}
