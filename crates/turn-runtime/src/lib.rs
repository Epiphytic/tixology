//! Native Layer 2 runtime crate for agent-turn hook dispatch, assignment
//! verification, intake injection, signed `path-policy-v1` enforcement,
//! `turn-update` outbox delivery, trace/memory/commit notifications,
//! host launch supervision, and pool rollout control.

pub mod agent_launch;
pub mod assignment;
pub mod binding;
pub mod commit_notification_hook;
pub mod dispatch;
pub mod fs_private;
pub mod intake;
pub mod ledger;
pub mod memory_hook;
pub mod path_policy_hook;
pub mod pool_rollout;
pub mod trace_hook;
pub mod turn_update;

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tixology_turn_policy::TurnPolicyError;

pub const POLICY_DENY_MESSAGE: &str = "Tixology could not verify the assigned path policy. Check the claim and signed policy before retrying.";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnRuntimeError {
    pub code: String,
    pub message: String,
    pub exit_code: u8,
}

impl TurnRuntimeError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            exit_code: 1,
        }
    }

    pub fn with_exit(code: impl Into<String>, message: impl Into<String>, exit_code: u8) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            exit_code,
        }
    }
}

impl fmt::Display for TurnRuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for TurnRuntimeError {}

impl From<TurnPolicyError> for TurnRuntimeError {
    fn from(err: TurnPolicyError) -> Self {
        Self::new(err.code, err.message)
    }
}

impl From<std::io::Error> for TurnRuntimeError {
    fn from(err: std::io::Error) -> Self {
        Self::new("io_error", err.to_string())
    }
}

impl From<serde_json::Error> for TurnRuntimeError {
    fn from(err: serde_json::Error) -> Self {
        Self::new("json_error", format!("invalid JSON: {err}"))
    }
}

impl From<rusqlite::Error> for TurnRuntimeError {
    fn from(err: rusqlite::Error) -> Self {
        Self::new("sqlite_error", err.to_string())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct HookResult {
    pub stdout_json: Value,
    pub stderr_message: Option<String>,
    pub exit_code: u8,
}

impl HookResult {
    pub fn ok_json(value: Value) -> Self {
        Self {
            stdout_json: value,
            stderr_message: None,
            exit_code: 0,
        }
    }

    pub fn ok_empty() -> Self {
        Self::ok_json(json!({}))
    }

    pub fn fail(exit_code: u8, message: impl Into<String>) -> Self {
        Self {
            stdout_json: json!({}),
            stderr_message: Some(message.into()),
            exit_code,
        }
    }

    pub fn agy_deny(message: impl Into<String>) -> Self {
        Self {
            stdout_json: json!({
                "decision": "deny",
                "reason": message.into(),
            }),
            stderr_message: None,
            exit_code: 0,
        }
    }
}

pub type RuntimeResult<T> = std::result::Result<T, TurnRuntimeError>;
