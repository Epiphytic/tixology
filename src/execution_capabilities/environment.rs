//! Isolation policy for a managed assignment.

use serde::{Deserialize, Serialize};

use super::ExecutionRequirements;

pub const ISOLATION_KEY: &str = "environment.isolation";

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Isolation {
    Process,
    Worktree,
    Container,
    Vm,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentTemplate {
    pub version: u8,
    pub minimum: Option<Isolation>,
    #[serde(default)]
    pub allow_sequential_checkout: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyError {
    InvalidVersion,
    InvalidTicketMinimum,
    UnsupportedIsolation,
}

/// Inputs supplied by the trusted deployment and the accepted ticket revision.
pub struct AssignmentPolicy<'a> {
    pub template: Option<EnvironmentTemplate>,
    pub operator_minimum: Option<Isolation>,
    pub worker_minimum: Option<Isolation>,
    pub secret_minimum: Option<Isolation>,
    pub mutually_untrusted: bool,
    pub requested: Option<Isolation>,
    pub supported: &'a [Isolation],
    pub requirements: &'a ExecutionRequirements,
}

impl AssignmentPolicy<'_> {
    pub fn resolve(&self) -> Result<Option<Isolation>, PolicyError> {
        if self.template.is_some_and(|template| template.version != 1) {
            return Err(PolicyError::InvalidVersion);
        }
        let ticket = self.requirements.minimum_isolation()?;
        let minimum = [
            self.template.and_then(|template| template.minimum),
            self.operator_minimum,
            self.worker_minimum,
            self.secret_minimum,
            self.mutually_untrusted.then_some(Isolation::Vm),
            ticket,
            self.requested,
        ]
        .into_iter()
        .flatten()
        .max();
        if self.template.is_none() && minimum.is_none() {
            return Ok(None);
        }
        let default = if self.requested == Some(Isolation::Process)
            && self
                .template
                .is_some_and(|template| template.allow_sequential_checkout)
        {
            Isolation::Process
        } else {
            Isolation::Worktree
        };
        let selected = default.max(minimum.unwrap_or(default));
        if !self.supported.contains(&selected) {
            return Err(PolicyError::UnsupportedIsolation);
        }
        Ok(Some(selected))
    }
}

impl ExecutionRequirements {
    pub fn minimum_isolation(&self) -> Result<Option<Isolation>, PolicyError> {
        let Some(values) = self.0.entries.get(ISOLATION_KEY) else {
            return Ok(None);
        };
        parse_isolation(values.as_slice())
            .map(Some)
            .ok_or(PolicyError::InvalidTicketMinimum)
    }
}

pub(super) fn parse_isolation(values: &[String]) -> Option<Isolation> {
    let [value] = values else {
        return None;
    };
    match value.as_str() {
        "process" => Some(Isolation::Process),
        "worktree" => Some(Isolation::Worktree),
        "container" => Some(Isolation::Container),
        "vm" => Some(Isolation::Vm),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Labels, Values};
    use super::*;

    #[test]
    fn resolves_strongest_floor_and_requires_dual_process_opt_in() {
        use Isolation::*;
        let requirements = ExecutionRequirements::default();
        let mut input = AssignmentPolicy {
            template: None,
            operator_minimum: None,
            worker_minimum: None,
            secret_minimum: None,
            mutually_untrusted: false,
            requested: None,
            supported: &[Process, Worktree, Container, Vm],
            requirements: &requirements,
        };
        assert_eq!(input.resolve(), Ok(None));
        input.requested = Some(Process);
        assert_eq!(input.resolve(), Ok(Some(Worktree)));
        input.template = Some(EnvironmentTemplate {
            version: 2,
            minimum: None,
            allow_sequential_checkout: true,
        });
        assert_eq!(input.resolve(), Err(PolicyError::InvalidVersion));
        input.requested = None;
        input.template = Some(EnvironmentTemplate {
            version: 1,
            minimum: None,
            allow_sequential_checkout: true,
        });
        assert_eq!(input.resolve(), Ok(Some(Worktree)));
        input.requested = Some(Process);
        assert_eq!(input.resolve(), Ok(Some(Process)));
        input.operator_minimum = Some(Container);
        input.worker_minimum = Some(Worktree);
        input.secret_minimum = Some(Vm);
        assert_eq!(input.resolve(), Ok(Some(Vm)));
        input.secret_minimum = None;
        let stronger = ExecutionRequirements(Labels {
            entries: [(ISOLATION_KEY.into(), Values::Single("vm".into()))].into(),
        });
        input.requirements = &stronger;
        assert_eq!(input.resolve(), Ok(Some(Vm)));
        input.requirements = &requirements;
        input.mutually_untrusted = true;
        assert_eq!(input.resolve(), Ok(Some(Vm)));
        input.supported = &[Process, Worktree, Container];
        assert_eq!(input.resolve(), Err(PolicyError::UnsupportedIsolation));
    }
}
