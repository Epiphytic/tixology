//! Wire format for a read-only role preflight report.

use serde::{Deserialize, Serialize};

pub const FORMAT: &str = "role-preflight-v1";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    Coordinator,
    Builder,
    OntologyReviewer,
    TechnicalReviewer,
    Integrator,
}

impl Role {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Coordinator => "coordinator",
            Self::Builder => "builder",
            Self::OntologyReviewer => "ontology-reviewer",
            Self::TechnicalReviewer => "technical-reviewer",
            Self::Integrator => "integrator",
        }
    }
}

impl std::str::FromStr for Role {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "coordinator" => Ok(Self::Coordinator),
            "builder" => Ok(Self::Builder),
            "ontology-reviewer" => Ok(Self::OntologyReviewer),
            "technical-reviewer" => Ok(Self::TechnicalReviewer),
            "integrator" => Ok(Self::Integrator),
            _ => Err(
                "choose coordinator, builder, ontology-reviewer, technical-reviewer or integrator",
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Pass,
    Failed,
    Unavailable,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Check {
    pub check: String,
    pub status: Status,
    pub code: String,
    pub action: Option<String>,
}

impl Check {
    pub fn pass(check: &str, code: &str) -> Self {
        Self::new(check, Status::Pass, code, None)
    }

    pub fn failed(check: &str, code: &str, action: &str) -> Self {
        Self::new(check, Status::Failed, code, Some(action))
    }

    pub fn unavailable(check: &str, code: &str, action: &str) -> Self {
        Self::new(check, Status::Unavailable, code, Some(action))
    }

    fn new(check: &str, status: Status, code: &str, action: Option<&str>) -> Self {
        Self {
            check: check.into(),
            status,
            code: code.into(),
            action: action.map(str::to_owned),
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub format: String,
    pub task_id: String,
    pub role: Role,
    pub principal: Option<String>,
    pub expected_revision: i64,
    pub effective_revision: Option<i64>,
    pub workflow_digest: Option<String>,
    pub transition: Option<String>,
    pub artifact_head: Option<String>,
    pub checks: Vec<Check>,
}

impl Report {
    pub fn new(id: &str, role: Role, revision: i64) -> Self {
        Self {
            format: FORMAT.into(),
            task_id: id.into(),
            role,
            principal: None,
            expected_revision: revision,
            effective_revision: None,
            workflow_digest: None,
            transition: None,
            artifact_head: None,
            checks: Vec::new(),
        }
    }

    pub fn status(&self) -> Status {
        if self
            .checks
            .iter()
            .any(|check| check.status == Status::Failed)
        {
            Status::Failed
        } else if self.checks.is_empty()
            || self
                .checks
                .iter()
                .any(|check| check.status == Status::Unavailable)
        {
            Status::Unavailable
        } else {
            Status::Pass
        }
    }
}
