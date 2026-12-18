use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{Failure, Operation, authority::READ, validate_id};

pub(super) mod dependencies;
mod diagnosis;
pub(super) mod edit;
pub(super) mod guard;
mod snapshot;

const MAX_CHANGES: usize = 100;

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    changes: Option<Vec<Change>>,
    #[serde(default)]
    findings_offset: u32,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Change {
    op: Edit,
    kind: Kind,
    from: String,
    to: String,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Edit {
    Add,
    Remove,
}

#[derive(Clone, Copy, Serialize, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(rename_all = "snake_case")]
enum Kind {
    DependsOn,
    PhasePrerequisite,
}

type Edges = BTreeMap<(Kind, String, String), Option<String>>;

fn unknown(visibility: &str, reason: &str) -> Value {
    json!({
        "outcome":"unknown", "visibility":visibility,
        "reason":reason, "findings":[], "findings_truncated":false
    })
}

fn report(current: Value, proposed: Option<Value>) -> Value {
    json!({"version": 1, "current": current, "proposed": proposed})
}

impl Operation<'_> {
    pub(super) fn check_graph(&self) -> Result<Value, Failure> {
        let input: Input = self.parse()?;
        if input
            .changes
            .as_ref()
            .is_some_and(|changes| changes.len() > MAX_CHANGES)
        {
            return Err(Failure::bad_request(
                "graph check supports at most 100 changes",
            ));
        }
        if !self.permitted("task", "/task/", READ)? {
            if !self
                .read_branches()?
                .iter()
                .any(|branch| branch.starts_with("/task/"))
            {
                return Err(Failure::forbidden());
            }
            // This decision must precede every read or validation of graph records.
            let incomplete = unknown("incomplete", "root_task_read_required");
            return Ok(report(
                incomplete.clone(),
                input.changes.map(|_| incomplete),
            ));
        }
        let Some(snapshot) = snapshot::load(
            self,
            input.changes.as_deref().unwrap_or_default(),
            snapshot::DIAGNOSTIC_LIMITS,
        )?
        else {
            let limited = unknown("complete", "snapshot_limit");
            return Ok(report(limited.clone(), input.changes.map(|_| limited)));
        };
        let current = diagnosis::evaluate_page(
            input.findings_offset,
            snapshot.project(&snapshot.edges, self.req.now, snapshot::DIAGNOSTIC_LIMITS),
        );
        let revision = input
            .changes
            .as_deref()
            .map(|changes| edit::preview(self, &snapshot, changes))
            .transpose()?
            .flatten();
        let proposed = input
            .changes
            .map(|changes| {
                let mut edges = snapshot.edges.clone();
                for change in changes {
                    validate_id(&change.from)?;
                    validate_id(&change.to)?;
                    if !snapshot.has_endpoint(change.kind, &change.from)
                        || !snapshot.has_endpoint(change.kind, &change.to)
                    {
                        return Err(Failure::bad_request("graph change endpoint unavailable"));
                    }
                    let edge = (change.kind, change.from, change.to);
                    match change.op {
                        Edit::Add => {
                            edges.entry(edge).or_insert(None);
                        }
                        Edit::Remove => {
                            edges.remove(&edge);
                        }
                    }
                }
                Ok(diagnosis::evaluate_page(
                    input.findings_offset,
                    snapshot.project(&edges, self.req.now, snapshot::DIAGNOSTIC_LIMITS),
                ))
            })
            .transpose()?;
        let mut result = report(current, proposed);
        if let Some(revision) = revision {
            result["dependency_revision"] = json!(revision);
        }
        Ok(result)
    }
}
