//! Pure, digest-pinned workflow evaluation on managed resources.
//!
//! Adapters authenticate actors and evidence and persist accepted inputs and
//! checkpoints. Each evaluation returns action intents without performing I/O.

mod definition;
mod machine;
mod vectors;

pub use definition::*;
pub use machine::*;
pub use vectors::*;

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowError {
    Definition,
    Cycle,
    Limit,
    Pin,
    Input,
    Transition,
    Evidence,
    Role,
    Approval,
    Clock,
    TooEarly,
    Checkpoint,
}

impl std::fmt::Display for WorkflowError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Definition => "invalid workflow definition",
            Self::Cycle => "workflow graph contains a cycle",
            Self::Limit => "workflow limit exceeded",
            Self::Pin => "pinned workflow definition is unavailable",
            Self::Input => "invalid workflow input",
            Self::Transition => "no matching workflow transition",
            Self::Evidence => "required workflow evidence is missing",
            Self::Role => "actor role is not permitted",
            Self::Approval => "approval requires an independent reviewer",
            Self::Clock => "invalid workflow time",
            Self::TooEarly => "workflow timer is not due",
            Self::Checkpoint => "invalid workflow checkpoint",
        })
    }
}

impl std::error::Error for WorkflowError {}
