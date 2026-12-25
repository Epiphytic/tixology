//! Read-only next-information commands for an already scoped workflow agent.

use serde::{Deserialize, Serialize};

use crate::error::TurnPolicyError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WorkflowRole {
    Reviewer,
    Approver,
    Coordinator,
    Integrator,
    Ontology,
}

impl WorkflowRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reviewer => "reviewer",
            Self::Approver => "approver",
            Self::Coordinator => "coordinator",
            Self::Integrator => "integrator",
            Self::Ontology => "ontology",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, TurnPolicyError> {
        match raw {
            "reviewer" => Ok(Self::Reviewer),
            "approver" => Ok(Self::Approver),
            "coordinator" => Ok(Self::Coordinator),
            "integrator" => Ok(Self::Integrator),
            "ontology" => Ok(Self::Ontology),
            _ => Err(TurnPolicyError::new(
                "invalid_role",
                "unknown workflow role",
            )),
        }
    }

    fn purpose(self) -> &'static str {
        match self {
            Self::Reviewer => {
                "Verify the signed assignment and exact artifact before testing or giving a verdict."
            }
            Self::Approver => {
                "Compare the pending proposal, its recorded before-state, and its current target."
            }
            Self::Coordinator => {
                "Verify the signed owner, effective revision, and handoff before coordinating work."
            }
            Self::Integrator => {
                "Match the signed review handoff to the exact candidate and its verification evidence."
            }
            Self::Ontology => {
                "Compare the recorded ontology edit with its exact signed source and version."
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleGuidanceInput {
    pub role: WorkflowRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ontology: Option<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_turn: Option<String>,
}

fn is_valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_valid_review_turn(value: &str) -> bool {
    let Some(hex_part) = value.strip_prefix("review-ready:") else {
        return false;
    };
    hex_part.len() == 64
        && hex_part
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn is_valid_source(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

fn is_valid_spec_path(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("/spec/") else {
        return false;
    };
    if rest.is_empty() {
        return true;
    }
    let Some(stripped) = rest.strip_suffix('/') else {
        return false;
    };
    stripped.split('/').all(|seg| {
        !seg.is_empty()
            && seg
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    })
}

fn format_arg(value: &str) -> String {
    if value.starts_with('-') {
        format!("-- {value}")
    } else {
        value.to_string()
    }
}

/// POSIX single-quote escaping matching Python's `shlex.quote`.
pub fn shlex_quote(value: &str) -> String {
    if value.is_empty() {
        return "''".to_string();
    }
    if value.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'%' | b'@' | b'+' | b',' | b'.' | b'/' | b':' | b'=' | b'_' | b'-'
            )
    }) {
        return value.to_string();
    }
    let escaped = value.replace('\'', "'\"'\"'");
    format!("'{escaped}'")
}

/// Render read-only next-information commands using only verified launcher anchors.
pub fn next_information(input: &RoleGuidanceInput) -> Result<String, TurnPolicyError> {
    let role = input.role;
    if let Some(ref task) = input.task
        && !is_valid_id(task)
    {
        return Err(TurnPolicyError::new("invalid_task_id", "invalid task ID"));
    }
    if let Some(ref proposal) = input.proposal
        && (!matches!(role, WorkflowRole::Approver | WorkflowRole::Ontology)
            || !is_valid_id(proposal))
    {
        return Err(TurnPolicyError::new(
            "invalid_proposal_scope",
            "invalid proposal scope",
        ));
    }
    if input.ontology.is_some() && role != WorkflowRole::Ontology {
        return Err(TurnPolicyError::new(
            "invalid_ontology_scope",
            "invalid ontology scope",
        ));
    }
    if let Some(ref review_turn) = input.review_turn
        && (!matches!(role, WorkflowRole::Reviewer | WorkflowRole::Integrator)
            || input.task.is_none()
            || !is_valid_review_turn(review_turn))
    {
        return Err(TurnPolicyError::new(
            "invalid_review_turn_scope",
            "invalid review turn scope",
        ));
    }

    let mut commands = Vec::new();
    if matches!(role, WorkflowRole::Approver | WorkflowRole::Ontology) {
        if let Some(ref proposal) = input.proposal {
            commands.push(format!("tix approvals show {}", format_arg(proposal)));
        } else if role == WorkflowRole::Approver {
            commands.push("tix approvals list".to_string());
            commands.push("tix approvals list --after CURSOR".to_string());
        }
    }
    if let Some(ref task) = input.task {
        let target = format_arg(task);
        commands.push(format!("tix status {target}"));
        commands.push(format!("tix read {target}"));
        if matches!(
            role,
            WorkflowRole::Reviewer | WorkflowRole::Coordinator | WorkflowRole::Integrator
        ) {
            commands.push(format!("tix request GET /tasks/{task}/workflow"));
            commands.push(format!("tix comments {target}"));
            if target != *task {
                commands.push(format!("tix comments --after CURSOR {target}"));
            } else {
                commands.push(format!("tix comments {target} --after CURSOR"));
            }
        }
        if let Some(ref review_turn) = input.review_turn {
            commands.push(format!(
                "tix request GET /tasks/{task}/review-readiness/{review_turn}"
            ));
        } else if matches!(role, WorkflowRole::Reviewer | WorkflowRole::Integrator) {
            commands.push(format!("tix request GET /tasks/{task}/detached-review"));
        }
    }
    if let Some((ref destination, ref source)) = input.ontology {
        if !is_valid_spec_path(destination) || !is_valid_source(source) {
            return Err(TurnPolicyError::new(
                "invalid_ontology_binding",
                "invalid ontology binding",
            ));
        }
        let query = format!(
            r#"{{"mode":"import","destination":{},"source":{}}}"#,
            serde_json::to_string(destination)
                .map_err(|_| TurnPolicyError::new("serialization_error", "invalid destination"))?,
            serde_json::to_string(source)
                .map_err(|_| TurnPolicyError::new("serialization_error", "invalid source"))?,
        );
        commands.push(format!(
            "printf '%s\\n' {} | tix export turtle -",
            shlex_quote(&query)
        ));
    }
    if commands.is_empty() {
        return Err(TurnPolicyError::new(
            "no_verified_scope",
            "workflow role has no verified scope",
        ));
    }

    let mut guidance = commands
        .iter()
        .map(|cmd| format!("- `{cmd}`"))
        .collect::<Vec<_>>()
        .join("\n");
    if role == WorkflowRole::Reviewer
        && let Some(ref task) = input.task
        && input.review_turn.is_none()
    {
        guidance.push_str(&format!(
            "\nFor a detached changes_requested decision, check builder_feedback_supported in the \
             detached review read. If true, give the next builder the requested changes in \
             builder_feedback. Put private review details in evidence. If the capability is absent, \
             omit builder_feedback and report that builder feedback delivery is unavailable. \
             Use the handoff_operation_id and review_generation from your current review acquisition. \
             Submit the authorized decision JSON on standard input to \
             `tix request POST /tasks/{task}/detached-review/decision --json -`."
        ));
    }
    Ok(format!(
        "\n{} Start with the signed evidence already available. \
         If the scoped session exposes Tix, fetch missing evidence with these read-only commands. \
         Use the returned cursor for CURSOR. If evidence remains inaccessible, report the gap.\n\
         {guidance}\n",
        role.purpose()
    ))
}
