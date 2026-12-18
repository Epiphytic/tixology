use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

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
    findings_offset: Option<u32>,
    expected_revision: Option<String>,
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
        if input.findings_offset.is_some() != input.expected_revision.is_some() {
            return Err(Failure::bad_request(
                "supply findings_offset and expected_revision together",
            ));
        }
        let stale = || Failure::new(409, "graph findings changed, restart from the first page");
        let Some(snapshot) = snapshot::load(
            self,
            input.changes.as_deref().unwrap_or_default(),
            snapshot::DIAGNOSTIC_LIMITS,
        )?
        else {
            if input.expected_revision.is_some() {
                return Err(stale());
            }
            let limited = unknown("complete", "snapshot_limit");
            return Ok(report(limited.clone(), input.changes.map(|_| limited)));
        };
        let revision_for_page = || -> Result<String, Failure> {
            let mut hash = Sha256::new();
            hash.update(b"tix-graph-findings-v1\0");
            hash.update(snapshot.revision_material(self.req.now)?);
            hash.update(
                serde_json::to_vec(&(self.project, &input.changes))
                    .map_err(|_| Failure::internal())?,
            );
            Ok(format!("{:x}", hash.finalize()))
        };
        if let Some(expected) = &input.expected_revision
            && *expected != revision_for_page()?
        {
            return Err(stale());
        }
        let current = diagnosis::evaluate_page(
            input.findings_offset.unwrap_or_default(),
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
            .as_ref()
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
                    let edge = (change.kind, change.from.clone(), change.to.clone());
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
                    input.findings_offset.unwrap_or_default(),
                    snapshot.project(&edges, self.req.now, snapshot::DIAGNOSTIC_LIMITS),
                ))
            })
            .transpose()?;
        let mut result = report(current, proposed);
        if let Some(expected) = input.expected_revision {
            result["findings_revision"] = json!(expected);
        } else if result["current"]["findings_truncated"] == true
            || result["proposed"]["findings_truncated"] == true
        {
            result["findings_revision"] = json!(revision_for_page()?);
        }
        if let Some(revision) = revision
            && result["proposed"]["outcome"] != "infeasible"
            && result["proposed"]["reason"] != "snapshot_limit"
        {
            result["dependency_revision"] = json!(revision);
        }
        Ok(result)
    }
}
