//! Structured error types for `tixology-ci-ops` with safe diagnostics that
//! never echo secret material or raw command environments.

use std::fmt;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CiOpsError {
    pub code: String,
    pub message: String,
    #[serde(default)]
    pub retryable: bool,
}

impl CiOpsError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            retryable: false,
        }
    }

    pub fn retryable(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            retryable: true,
        }
    }

    pub fn is_input_error(&self) -> bool {
        matches!(
            self.code.as_str(),
            "invalid_input"
                | "invalid_config"
                | "invalid_json"
                | "invalid_yaml"
                | "invalid_digest"
                | "invalid_signature"
                | "insecure_path"
                | "refused"
                | "awaiting_plan"
                | "superseded"
                | "stale_revision"
                | "permission_denied"
                | "missing_secret_ref"
                | "not_found"
                | "forbidden_self_approve"
                | "forbidden_self_merge"
                | "forbidden_grant"
                | "forbidden_history_grant"
                | "forbidden_history_proposal"
                | "forbidden_spec_destination"
                | "invalid_grants"
                | "invalid_pubkey"
                | "verdict_state_mismatch"
                | "stale_verdict"
                | "not_owned_by_review_fix"
                | "duplicate_listener_signer_ref"
                | "forbidden_listener_signer_ref"
                | "invalid_base_ref"
                | "pr_head_mismatch"
                | "pr_number_mismatch"
                | "signer_key_mismatch"
                | "enrollment_mismatch"
                | "broker_unconfigured"
                | "handoff_unconfigured"
                | "verification_unconfigured"
                | "ontology_unconfigured"
                | "disallowed_placement"
                | "plugin_disabled"
                | "review_fix_disabled"
        )
    }

    pub fn exit_code(&self) -> u8 {
        if self.code == "unconfirmed" {
            3
        } else if self.is_input_error() {
            2
        } else {
            1
        }
    }
}

impl fmt::Display for CiOpsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for CiOpsError {}

impl From<std::io::Error> for CiOpsError {
    fn from(err: std::io::Error) -> Self {
        Self::new("io_error", format!("I/O failure ({})", err.kind()))
    }
}

impl From<serde_json::Error> for CiOpsError {
    fn from(_: serde_json::Error) -> Self {
        Self::new("invalid_json", "JSON parsing or serialization failed")
    }
}

impl From<tixology_turn_policy::TurnPolicyError> for CiOpsError {
    fn from(err: tixology_turn_policy::TurnPolicyError) -> Self {
        Self::new(err.code, err.message)
    }
}

pub type CiResult<T> = Result<T, CiOpsError>;
